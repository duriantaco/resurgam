from __future__ import annotations

import copy
import hashlib
import json
import os
from unittest import mock

import pytest

from resurgam.intelligence.capability_reports import (
    MAX_CAPABILITY_DOCUMENT_BYTES,
    import_case_capabilities,
    parse_capa_document,
)
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.operations import ingest_case_artifact


ARTIFACT_BYTES = b"software under review"
ARTIFACT_SHA256 = hashlib.sha256(ARTIFACT_BYTES).hexdigest()


def capa_document(*, sha256=ARTIFACT_SHA256):
    """A small current capa result, containing no actual executable input."""

    return {
        "meta": {
            "flavor": "static",
            "version": "9.0.0",
            "sample": {
                "sha256": sha256,
                "path": "/producer/private/software.bin",
            },
            "analysis": {"format": "pe"},
        },
        "rules": {
            "read a configuration file": {
                "meta": {
                    "name": "read a configuration file",
                    "namespace": "data-manipulation/configuration",
                    "description": "Reads configuration values from a file.",
                    "scopes": {"static": "function", "dynamic": "call"},
                },
                "source": "unprojected rule definition",
                "matches": [
                    [
                        {"type": "absolute", "value": 4096},
                        {
                            "success": True,
                            "node": {
                                "type": "feature",
                                "feature": {"type": "string", "string": "settings"},
                            },
                            "children": [],
                            "locations": [{"type": "absolute", "value": 4097}],
                        },
                    ]
                ],
            }
        },
    }


def encoded(document):
    return json.dumps(document).encode("utf-8")


def only_rule(document):
    return next(iter(document["rules"].values()))


def parse(document):
    return parse_capa_document(encoded(document), expected_sha256=ARTIFACT_SHA256)


@pytest.fixture
def artifact_case(tmp_path):
    workspace = tmp_path / "workspace"
    source = tmp_path / "software.bin"
    source.write_bytes(ARTIFACT_BYTES)
    with CaseStore.create(workspace, "review") as case:
        imported = ingest_case_artifact(case, source)
        yield case, imported["entity"]["id"]


def test_normalizes_only_capability_metadata_in_stable_order():
    document = capa_document()
    second = copy.deepcopy(only_rule(document))
    second["meta"].update(name="a second capability", namespace=None, description="")
    second["meta"]["scopes"]["static"] = "file"
    second["matches"].append(copy.deepcopy(second["matches"][0]))
    document["rules"]["a second capability"] = second
    result = parse(document)

    assert result.artifact_sha256 == ARTIFACT_SHA256
    assert result.tool_version == "9.0.0"
    assert result.sample_format == "pe"
    assert [item.name for item in result.capabilities] == [
        "a second capability",
        "read a configuration file",
    ]
    assert result.capabilities[0].to_dict() == {
        "name": "a second capability",
        "namespace": None,
        "description": "",
        "scope": "file",
        "match_count": 2,
    }
    assert "private" not in repr(result)
    assert "unprojected" not in repr(result)
    assert "4096" not in repr(result)


def test_empty_rule_report_is_valid_without_inferring_safety():
    document = capa_document()
    document["rules"] = {}
    assert parse(document).capabilities == ()


@pytest.mark.parametrize("flag", ["lib", "is_subscope_rule", "capa/subscope-rule"])
def test_internal_helpers_are_counted_but_not_displayed_as_capabilities(flag):
    document = capa_document()
    only_rule(document)["meta"][flag] = True
    result = parse(document)
    assert result.capabilities == ()
    assert result.helper_rule_count == 1


def test_conflicting_subscope_flags_are_rejected():
    document = capa_document()
    only_rule(document)["meta"].update(
        {"is_subscope_rule": True, "capa/subscope-rule": False}
    )
    with pytest.raises(ValueError, match="conflicting subscope"):
        parse(document)


def test_redacted_source_and_optional_rule_text_are_supported():
    document = capa_document()
    rule = only_rule(document)
    del rule["source"]
    del rule["meta"]["namespace"]
    del rule["meta"]["description"]
    result = parse(document)
    assert result.capabilities[0].namespace is None
    assert result.capabilities[0].description == ""


@pytest.mark.parametrize("sample_format", ["pe", "elf", "dotnet", "sc32", "sc64"])
def test_supports_recognized_static_input_formats(sample_format):
    document = capa_document()
    document["meta"]["analysis"]["format"] = sample_format
    assert parse(document).sample_format == sample_format


@pytest.mark.parametrize("flavor", ["dynamic", "", None, [], 1])
def test_rejects_dynamic_and_missing_flavor(flavor):
    document = capa_document()
    document["meta"]["flavor"] = flavor
    with pytest.raises(ValueError, match="flavor='static'"):
        parse(document)


@pytest.mark.parametrize("sample_format", ["cape", "drakvuf", "unknown", None, {}])
def test_rejects_unsupported_sample_formats(sample_format):
    document = capa_document()
    document["meta"]["analysis"]["format"] = sample_format
    with pytest.raises(ValueError, match="unsupported static"):
        parse(document)


@pytest.mark.parametrize("digest", ["b" * 64, "A" * 64, None, [], "not a digest"])
def test_rejects_unbound_or_mismatched_sample_digest(digest):
    document = capa_document(sha256=digest)
    with pytest.raises(ValueError, match="SHA-256"):
        parse(document)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("name", "a different rule", "does not match"),
        ("name", 42, "must be a string"),
        ("name", "x" * 513, "512-byte"),
        ("namespace", {}, "must be a string"),
        ("namespace", "x" * 513, "512-byte"),
        ("description", [], "must be a string"),
        ("description", "x" * 4097, "4096-byte"),
        ("description", "contains\x00nul", "control characters"),
        ("scopes", "function", "JSON object"),
        ("scopes", {"static": "process"}, "static scope"),
        ("scopes", {"dynamic": "call"}, "static scope"),
        ("lib", "false", "must be boolean"),
        ("capa/subscope-rule", 1, "must be boolean"),
    ],
)
def test_rejects_malformed_rule_metadata(field, value, message):
    document = capa_document()
    only_rule(document)["meta"][field] = value
    with pytest.raises(ValueError, match=message):
        parse(document)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (None, "match pairs"),
        ({}, "match pairs"),
        ([], "match pairs"),
        ([{}], "address/result pair"),
        ([[{}, {}]], "static address"),
        ([[{"type": "no address"}, {"success": False}]], "successful results"),
        ([[{"type": "no address"}, {"success": True}]], "match node"),
    ],
)
def test_rejects_malformed_match_records(value, message):
    document = capa_document()
    only_rule(document)["matches"] = value
    with pytest.raises(ValueError, match=message):
        parse(document)


@pytest.mark.parametrize(
    "address",
    [
        {"type": "no address"},
        {"type": "no address", "value": None},
        {"type": "relative", "value": -1},
        {"type": "file", "value": 0},
        {"type": "dn token", "value": 123},
        {"type": "dn token offset", "value": [123, 4]},
    ],
)
def test_static_address_variants_are_validated_but_not_projected(address):
    document = capa_document()
    only_rule(document)["matches"][0][0] = address
    assert parse(document).capabilities[0].match_count == 1


@pytest.mark.parametrize(
    "address",
    [
        {"type": "call", "value": [1, 2, 3, 4]},
        {"type": "process", "value": [1, 2]},
        {"type": "absolute", "value": True},
        {"type": "absolute", "value": 2**65},
        {"type": "absolute", "value": 1.2},
        {"type": "dn token offset", "value": [1]},
    ],
)
def test_rejects_invalid_or_dynamic_match_addresses(address):
    document = capa_document()
    only_rule(document)["matches"][0][0] = address
    with pytest.raises(ValueError, match="static address"):
        parse(document)


def test_nested_match_structure_is_validated():
    document = capa_document()
    match = only_rule(document)["matches"][0][1]
    match["children"] = [{"success": "yes"}]
    with pytest.raises(ValueError, match="must be boolean"):
        parse(document)
    match["children"] = []
    match["captures"] = {"configuration": 1}
    with pytest.raises(ValueError, match="capture locations"):
        parse(document)


@pytest.mark.parametrize(
    "payload",
    [
        b'{"meta":{},"meta":{}}',
        b'{"meta":{"flavor":"static","flavor":"dynamic"}}',
        b'{"unknown":NaN}',
        b'{"unknown":1e999}',
        b'{"unknown":"\\ud800"}',
        b"\xff",
        b"not JSON",
        b"{} trailing",
        "{}".encode("utf-16"),
    ],
)
def test_rejects_ambiguous_nonfinite_or_invalid_json(payload):
    with pytest.raises(ValueError):
        parse_capa_document(payload, expected_sha256=ARTIFACT_SHA256)


def test_bounds_size_depth_rule_count_and_text_before_import():
    with pytest.raises(ValueError, match="4 MiB"):
        parse_capa_document(
            b" " * (MAX_CAPABILITY_DOCUMENT_BYTES + 1),
            expected_sha256=ARTIFACT_SHA256,
        )
    with pytest.raises(ValueError, match="32-level"):
        parse_capa_document(b"[" * 2000 + b"]" * 2000, expected_sha256=ARTIFACT_SHA256)
    document = capa_document()
    rule = only_rule(document)
    document["rules"] = {f"rule {i}": rule for i in range(1001)}
    with pytest.raises(ValueError, match="1000-rule"):
        parse(document)
    document = capa_document()
    document["extra"] = "x" * (64 * 1024 + 1)
    with pytest.raises(ValueError, match="64 KiB"):
        parse(document)


def test_bounded_parser_ignores_escaped_braces_in_strings():
    document = capa_document()
    only_rule(document)["meta"]["description"] = '"quoted \\" text' + "[{" * 100
    assert parse(document).capabilities[0].description.endswith("[{")


def test_json_value_and_per_rule_match_counts_are_bounded():
    document = capa_document()
    document["extra"] = [None] * 100_000
    with pytest.raises(ValueError, match="100000-value"):
        parse(document)
    document = capa_document()
    only_rule(document)["matches"] = [None] * 10_001
    with pytest.raises(ValueError, match="10000 match pairs"):
        parse(document)


def test_import_persists_exact_raw_document_supplied_evidence_and_binding(
    artifact_case, tmp_path
):
    case, artifact_id = artifact_case
    payload = encoded(capa_document())
    document = tmp_path / "software.capa.json"
    document.write_bytes(payload)

    receipt = import_case_capabilities(case, document, artifact_reference=artifact_id)

    assert receipt["schema_version"] == "resurgam.capability-import.v1"
    assert receipt["counts"] == {"capabilities": 1, "helper_rules": 0}
    assert receipt["artifact_id"] == artifact_id
    digest = hashlib.sha256(payload).hexdigest()
    assert receipt["document"] == {
        "sha256": digest,
        "source_name": document.name,
        "format": "capa",
        "bytes": len(payload),
    }
    assert (case.root / receipt["collection"]["raw_path"]).read_bytes() == payload
    seed = receipt["seed"]
    assert seed["kind"] == "capability-report"
    assert seed["properties"]["document_sha256"] == digest
    assert seed["properties"]["artifact_sha256"] == ARTIFACT_SHA256
    assert seed["properties"]["binding"] == "matched-digest"
    assert "unprojected" not in repr(seed)
    assert "producer/private" not in repr(seed)
    graph = case.export_graph()
    observation = next(
        item for item in graph["observations"] if item["collector"] == "capa.supplied"
    )
    assert observation["mode"] == "supplied"
    assert observation["raw_sha256"] == digest
    assert observation["properties"]["binding"] == "sample-sha256-match"
    relationship = next(
        item
        for item in graph["relationships"]
        if item["predicate"] == "has-capability-report"
    )
    assert relationship["source_id"] == artifact_id
    assert relationship["target_id"] == seed["id"]
    coverage = next(
        item
        for item in case.list_coverage()
        if item.capability == "capa.supplied-import"
    )
    assert coverage.status == "complete"
    assert any("do not confirm runtime" in gap for gap in coverage.gaps)
    assert any("not independently verified" in gap for gap in coverage.gaps)
    assert any("safe" in gap for gap in coverage.gaps)


def test_import_resolves_digest_and_survives_case_reopen(artifact_case, tmp_path):
    case, _ = artifact_case
    document = tmp_path / "capa.json"
    document.write_bytes(encoded(capa_document()))
    receipt = import_case_capabilities(
        case, document, artifact_reference=ARTIFACT_SHA256
    )
    workspace = case.root.parent.parent
    with CaseStore.open(workspace, case.slug) as reopened:
        assert receipt["seed"] in reopened.export_graph()["entities"]


def test_import_preserves_helper_omission_as_a_visible_gap(artifact_case, tmp_path):
    case, artifact_id = artifact_case
    source = tmp_path / "helpers.json"
    document = capa_document()
    only_rule(document)["meta"]["lib"] = True
    source.write_bytes(encoded(document))
    receipt = import_case_capabilities(case, source, artifact_reference=artifact_id)
    assert receipt["counts"] == {"capabilities": 0, "helper_rules": 1}
    assert receipt["seed"]["properties"]["capabilities"] == []
    assert receipt["seed"]["properties"]["helper_rule_count"] == 1
    assert any(
        "1 library or subscope" in gap for gap in receipt["seed"]["properties"]["gaps"]
    )


@pytest.mark.parametrize("invalid_kind", ["digest", "second-rule", "dynamic"])
def test_invalid_import_leaves_case_graph_and_raw_store_unchanged(
    artifact_case, tmp_path, invalid_kind
):
    case, artifact_id = artifact_case
    before = case.export_graph()
    previous_files = sorted(
        path.relative_to(case.root) for path in case.root.rglob("*")
    )
    document = capa_document()
    if invalid_kind == "digest":
        document["meta"]["sample"]["sha256"] = "b" * 64
    elif invalid_kind == "dynamic":
        document["meta"]["flavor"] = "dynamic"
    else:
        document["rules"]["z malformed rule"] = {"meta": {"name": "z malformed rule"}}
    path = tmp_path / "invalid.json"
    path.write_bytes(encoded(document))
    with pytest.raises(ValueError):
        import_case_capabilities(case, path, artifact_reference=artifact_id)
    assert case.export_graph() == before
    assert (
        sorted(path.relative_to(case.root) for path in case.root.rglob("*"))
        == previous_files
    )


def test_missing_selected_artifact_does_not_read_document(artifact_case, tmp_path):
    case, _ = artifact_case
    with pytest.raises(ValueError, match="not attached"):
        import_case_capabilities(
            case, tmp_path / "nonexistent.json", artifact_reference="b" * 64
        )


@pytest.mark.parametrize("source_kind", ["symlink", "directory", "fifo", "oversized"])
def test_import_rejects_nonregular_or_oversized_files(
    artifact_case, tmp_path, source_kind
):
    case, artifact_id = artifact_case
    document = tmp_path / "report.json"
    if source_kind == "symlink":
        target = tmp_path / "target.json"
        target.write_bytes(encoded(capa_document()))
        document.symlink_to(target)
    elif source_kind == "directory":
        document.mkdir()
    elif source_kind == "fifo":
        os.mkfifo(document)
    else:
        with document.open("wb") as handle:
            handle.truncate(MAX_CAPABILITY_DOCUMENT_BYTES + 1)
    before = case.export_graph()
    with pytest.raises(ValueError):
        import_case_capabilities(case, document, artifact_reference=artifact_id)
    assert case.export_graph() == before


def test_failed_commit_rolls_back_report_and_raw_bytes(artifact_case, tmp_path):
    case, artifact_id = artifact_case
    document = tmp_path / "report.json"
    payload = encoded(capa_document())
    document.write_bytes(payload)
    before = case.export_graph()
    with mock.patch.object(
        case, "add_relationship", side_effect=RuntimeError("write failed")
    ):
        with pytest.raises(RuntimeError, match="write failed"):
            import_case_capabilities(case, document, artifact_reference=artifact_id)
    assert case.export_graph() == before
    digest = hashlib.sha256(payload).hexdigest()
    assert not any(
        path.is_file() and path.name == digest for path in case.root.rglob("*")
    )
