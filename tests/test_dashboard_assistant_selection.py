from __future__ import annotations

import unittest
from unittest.mock import Mock, patch

import pytest

from resurgam._json import canonical_json

from resurgam.dashboard.assistant_context import (
    build_assistant_context,
    parse_context_descriptor,
)
from resurgam.dashboard.repository import DashboardQueryError, DashboardRepository
from resurgam.intelligence.capability_reports import import_case_capabilities
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.operations import ingest_case_artifact
from resurgam.intelligence.sbom_operations import import_case_sbom


FIRST = "entity_" + "a" * 64
SECOND = "entity_" + "b" * 64


def page(items, cursor=None):
    return {"items": items, "page": {"next_cursor": cursor}}


class SelectedSoftwareContextTests(unittest.TestCase):
    def setUp(self):
        self.repository = Mock()
        self.artifact = {"id": SECOND, "sha256": "b" * 64, "label": "selected-package"}
        self.repository.artifacts.return_value = page([self.artifact])
        self.repository.analyses.return_value = page([])
        inventory = patch(
            "resurgam.dashboard.assistant_context._artifact_integrations",
            return_value={
                "components": [],
                "capabilities": [],
                "reports": [],
                "gaps": [],
                "counts": {"components": 0, "capabilities": 0, "reports": 0},
                "truncated": {
                    "components": False,
                    "capabilities": False,
                    "reports": False,
                },
            },
        )
        self.inventory = inventory.start()
        self.addCleanup(inventory.stop)
        self.reader = Mock()
        self.readers = Mock(return_value=self.reader)

    def build(self, **selection):
        return build_assistant_context(
            self.repository,
            {"view": "review", "artifact_id": SECOND, **selection},
            ghidra_documents=self.readers,
        )

    def test_only_selected_software_and_matching_analyses_are_supplied(self):
        self.repository.analyses.return_value = page(
            [
                {"id": "other", "artifact_id": FIRST, "artifact_sha256": "a" * 64},
                {
                    "id": "contradictory",
                    "artifact_id": SECOND,
                    "artifact_sha256": "a" * 64,
                },
                {"id": "selected", "artifact_id": SECOND, "artifact_sha256": "b" * 64},
            ]
        )
        result = self.build()
        self.assertEqual(result.context_label, "selected-package")
        self.assertEqual(result.sources[0].content, self.artifact)
        self.assertEqual(
            [item["id"] for item in result.sources[1].content["items"]], ["selected"]
        )
        self.assertFalse(result.sources[1].content["truncated"])
        self.repository.case.assert_not_called()
        self.repository.findings.assert_not_called()
        self.readers.assert_not_called()
        self.inventory.assert_called_once_with(self.repository, SECOND)
        self.assertEqual(
            [source.kind for source in result.sources[2:]],
            ["components", "capabilities", "reports", "coverage"],
        )

    def test_selection_and_analyses_can_be_on_later_pages(self):
        self.repository.artifacts.side_effect = [
            page([], "next-artifact"),
            page([self.artifact]),
        ]
        self.repository.analyses.side_effect = [
            page([], "next-analysis"),
            page([{"id": "selected", "artifact_id": SECOND}]),
        ]
        result = self.build(view="software")
        self.assertEqual(result.sources[1].content["items"][0]["id"], "selected")
        self.assertEqual(
            self.repository.artifacts.call_args.args[0].cursor, "next-artifact"
        )
        self.assertEqual(
            self.repository.analyses.call_args.args[0].cursor, "next-analysis"
        )

    def test_unknown_selection_does_not_fall_back_to_whole_case(self):
        self.repository.artifacts.return_value = page([{"id": FIRST}])
        with self.assertRaises(DashboardQueryError) as caught:
            self.build()
        self.assertEqual(caught.exception.code, "assistant_software_unavailable")
        self.repository.case.assert_not_called()
        self.repository.analyses.assert_not_called()
        self.inventory.assert_not_called()

    def test_repeated_cursor_and_returned_analysis_limit_are_explicit(self):
        self.repository.analyses.return_value = page([], "same")
        self.assertTrue(self.build().sources[1].content["truncated"])
        self.assertEqual(self.repository.analyses.call_count, 2)
        self.repository.analyses.return_value = page(
            [{"id": str(index), "artifact_id": SECOND} for index in range(21)]
        )
        result = self.build()
        self.assertTrue(result.sources[1].content["truncated"])
        self.assertEqual(len(result.sources[1].content["items"]), 20)

    def test_code_without_function_uses_only_selected_file(self):
        result = self.build(view="code")
        self.assertEqual(len(result.sources), 2)
        self.readers.assert_not_called()
        self.inventory.assert_not_called()

    def test_legacy_analysis_requires_exact_digest_and_no_conflicting_id(self):
        self.repository.analyses.return_value = page(
            [
                {"id": "legacy", "artifact_id": None, "artifact_sha256": "b" * 64},
                {"id": "unbound", "artifact_id": None, "artifact_sha256": None},
                {
                    "id": "conflicting",
                    "artifact_id": FIRST,
                    "artifact_sha256": "b" * 64,
                },
            ]
        )
        result = self.build()
        self.assertEqual(
            [item["id"] for item in result.sources[1].content["items"]], ["legacy"]
        )

    def test_cross_artifact_function_is_rejected_before_loading_code(self):
        self.reader.function_publication.return_value = {
            "function": {"name": "f", "entry": "0"}
        }
        self.repository.code_evidence_context.return_value = {
            "artifact_sha256": "a" * 64
        }
        with self.assertRaises(DashboardQueryError) as caught:
            self.build(view="code", analysis_id="analysis", function_id="function")
        self.assertEqual(caught.exception.code, "assistant_software_mismatch")
        self.reader.decompilation.assert_not_called()
        self.reader.disassembly.assert_not_called()

    def test_matching_function_keeps_selected_software_in_context(self):
        self.reader.function_publication.return_value = {
            "function": {"name": "f", "entry": "0"}
        }
        self.repository.code_evidence_context.return_value = {
            "artifact_sha256": "b" * 64
        }
        self.reader.decompilation.return_value = {"code": "return;"}
        self.reader.disassembly.return_value = {"items": []}
        self.reader.control_flow.return_value = {"items": []}
        result = self.build(view="code", analysis_id="analysis", function_id="function")
        self.assertEqual(result.title, "Ask about f")
        self.assertTrue(
            all(source.locator["artifact_id"] == SECOND for source in result.sources)
        )
        self.repository.case.assert_not_called()
        self.inventory.assert_not_called()

    def test_invalid_software_ids_and_case_wide_view_selections_are_rejected(self):
        for descriptor in (
            {"view": "review", "artifact_id": "../../another-case"},
            {"view": "findings", "artifact_id": SECOND},
            {"view": "review", "artifact_id": SECOND, "function_id": "f"},
        ):
            with self.subTest(descriptor=descriptor):
                with self.assertRaises(DashboardQueryError):
                    parse_context_descriptor(descriptor)


@pytest.mark.parametrize("view", ["integrations", "review", "software"])
def test_selected_assistant_uses_only_selected_artifact_reports(tmp_path, view):
    workspace = tmp_path / "workspace"
    identifiers = []
    with CaseStore.create(workspace, "selected-context") as case:
        for name in ("selected-package", "other-package"):
            sample = tmp_path / (name + ".bin")
            sample.write_text(name)
            artifact = ingest_case_artifact(case, sample)["entity"]
            identifiers.append(artifact["id"])
            report = tmp_path / (name + ".json")
            report.write_text(
                canonical_json(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.6",
                        "version": 1,
                        "components": [
                            {
                                "type": "library",
                                "name": name,
                                "purl": f"pkg:npm/{name}@1.0.0",
                            }
                        ],
                    }
                )
            )
            import_case_sbom(case, report, artifact_reference=artifact["id"])
            capability = tmp_path / (name + ".capa.json")
            capability_name = f"read {name} configuration"
            capability.write_text(
                canonical_json(
                    {
                        "meta": {
                            "flavor": "static",
                            "version": "9.0.0",
                            "sample": {"sha256": artifact["properties"]["sha256"]},
                            "analysis": {"format": "pe"},
                        },
                        "rules": {
                            capability_name: {
                                "meta": {
                                    "name": capability_name,
                                    "scopes": {"static": "file"},
                                },
                                "matches": [
                                    [
                                        {"type": "no address"},
                                        {
                                            "success": True,
                                            "node": {
                                                "type": "feature",
                                                "feature": {
                                                    "type": "string",
                                                    "string": "configuration",
                                                },
                                            },
                                            "children": [],
                                            "locations": [],
                                        },
                                    ]
                                ],
                            }
                        },
                    }
                )
            )
            import_case_capabilities(
                case, capability, artifact_reference=artifact["id"]
            )
        before = (case.export_json(), canonical_json(case.export_intelligence()))
    repository = DashboardRepository(
        workspace, "selected-context", cursor_secret=b"s" * 32
    )
    readers = Mock()
    bundle = build_assistant_context(
        repository,
        {"view": view, "artifact_id": identifiers[0]},
        ghidra_documents=readers,
    )
    rendered = canonical_json([source.prompt_record() for source in bundle.sources])
    assert "selected-package" in rendered
    assert "read selected-package configuration" in rendered
    assert "other-package" not in rendered
    assert identifiers[1] not in rendered
    assert all(
        source.locator["artifact_id"] == identifiers[0] for source in bundle.sources
    )
    assert all(
        source.locator == {"view": "integrations", "artifact_id": identifiers[0]}
        for source in bundle.sources
        if source.kind in {"components", "capabilities", "reports", "coverage"}
    )
    assert "supplied assertions" in rendered
    readers.assert_not_called()
    with CaseStore.open(workspace, "selected-context") as case:
        assert (
            case.export_json(),
            canonical_json(case.export_intelligence()),
        ) == before
    with pytest.raises(DashboardQueryError, match="Select software"):
        build_assistant_context(
            repository, {"view": "integrations"}, ghidra_documents=readers
        )


@pytest.mark.parametrize("view", ["integrations", "review", "software"])
def test_selected_assistant_bounds_whole_unicode_records_and_marks_omissions(view):
    data = {
        "artifact": {"id": FIRST, "label": "Selected software", "sha256": "a" * 64},
        "components": [{"name": "界" * 2048} for _ in range(100)],
        "capabilities": [{"name": "界" * 2048} for _ in range(100)],
        "reports": [{"name": "界" * 2048} for _ in range(30)],
        "gaps": ["界" * 2048 for _ in range(50)],
        "counts": {"components": 100, "capabilities": 100, "reports": 30},
        "truncated": {"components": False, "capabilities": False, "reports": False},
    }
    artifact = {**data["artifact"], "infrastructure": {"details": "界" * 100_000}}
    analyses = [
        {"id": f"analysis-{index}", "artifact_id": FIRST, "warnings": ["界" * 2048]}
        for index in range(20)
    ]
    repository = Mock()
    repository.artifacts.return_value = page([artifact])
    repository.analyses.return_value = page(analyses)
    with (
        patch("resurgam.intelligence.case.CaseStore.open"),
        patch(
            "resurgam.dashboard.integrations.get_artifact_integrations",
            return_value=data,
        ),
    ):
        bundle = build_assistant_context(
            repository,
            {"view": view, "artifact_id": FIRST},
            ghidra_documents=Mock(),
        )
    rendered = canonical_json([source.prompt_record() for source in bundle.sources])
    # Includes the source wrappers; leaves room for the provider's envelope below
    # its 192 KiB limit even when analysis and inventory previews are combined.
    assert len(rendered.encode("utf-8")) < 176 * 1024
    if view != "integrations":
        assert bundle.sources[0].content["assistant_truncated"] is True
        assert bundle.sources[0].content["assistant_omitted_fields"] == [
            "infrastructure"
        ]
        assert "infrastructure" not in bundle.sources[0].content
        assert bundle.sources[1].content["count"] == len(analyses)
        assert bundle.sources[1].content["count_is_lower_bound"] is False
        data["analyses"] = analyses
    for source in bundle.sources[1:]:
        assert source.content["truncated"] is True
        assert source.content["items"]
        assert (
            source.content["items"]
            == data[source.kind if source.kind != "coverage" else "gaps"][
                : len(source.content["items"])
            ]
        )


def test_oversized_analysis_is_marked_omitted_while_report_context_remains_available():
    repository = Mock()
    repository.artifacts.return_value = page(
        [{"id": FIRST, "sha256": "a" * 64, "label": "selected"}]
    )
    repository.analyses.return_value = page(
        [{"id": "large-analysis", "artifact_id": FIRST, "warnings": ["界" * 40_000]}]
    )
    data = {
        "components": [{"name": "reviewed-component"}],
        "capabilities": [],
        "reports": [],
        "gaps": [],
        "counts": {"components": 1, "capabilities": 0, "reports": 0},
        "truncated": {"components": False, "capabilities": False, "reports": False},
    }
    with patch(
        "resurgam.dashboard.assistant_context._artifact_integrations", return_value=data
    ):
        bundle = build_assistant_context(
            repository,
            {"view": "review", "artifact_id": FIRST},
            ghidra_documents=Mock(),
        )
    analysis = next(source for source in bundle.sources if source.kind == "analyses")
    assert analysis.content["items"] == []
    assert analysis.content["count"] == 1
    assert analysis.content["count_is_lower_bound"] is False
    assert analysis.content["truncated"] is True
    assert "does not mean no analysis was saved" in analysis.content["scope"]
    components = next(
        source for source in bundle.sources if source.kind == "components"
    )
    assert components.content["items"] == data["components"]
