from __future__ import annotations

import dataclasses
import hashlib
import stat
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from resurgam._json import canonical_json, stable_digest, strict_json_loads
from resurgam.intelligence import CaseStore, Entity, Finding, Observation, Relationship
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.operations import (
    analyse_case_artifact,
    commit_collection_batch,
    get_case_artifact,
    ingest_case_artifact,
    list_case_artifacts,
    list_cases,
)
from resurgam.tooling import (
    NativeInventoryToolRun,
    ToolIsolationReceipt,
    ToolRunReceipt,
    ToolStreamReceipt,
)
from resurgam.tooling import ghidra_v1, native_inventory_v1
from resurgam.tooling.contracts import GhidraConfiguration
from resurgam.tooling.executor import GhidraToolRun
from tests.test_ghidra_adapter import _documents as _ghidra_documents
from tests.test_native_inventory_adapter import _elf64_with_symbols


FIXED_TIME = datetime(2026, 7, 31, 4, 30, tzinfo=timezone.utc)


def fixed_clock() -> datetime:
    return FIXED_TIME


def _stream_receipt(payload: bytes) -> ToolStreamReceipt:
    return ToolStreamReceipt(
        retained_bytes=len(payload),
        total_bytes=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        truncated=False,
    )


class _OwnedNativeExecutor:
    """Exercise orchestration with the real worker and receipt contracts."""

    def __init__(self, *, image: str, limits: object) -> None:
        self.image = image
        self.limits = limits

    def run_native_inventory(self, artifact: Path, **values: object):
        configuration = values["configuration"]
        source_reference = str(values["source_reference"])
        request = configuration.request(source_reference=source_reference)
        result = native_inventory_v1.analyse_path(artifact, request)
        stdout = (canonical_json(result) + "\n").encode("utf-8")
        receipt = ToolRunReceipt(
            adapter_name="resurgam.native-inventory",
            adapter_version="1",
            adapter_sha256=hashlib.sha256(
                Path(native_inventory_v1.__file__).read_bytes()
            ).hexdigest(),
            artifact_sha256=str(values["expected_sha256"]),
            artifact_format=str(values["artifact_format"]),
            artifact_size=artifact.stat().st_size,
            analysis_request_sha256=str(values["analysis_request_sha256"]),
            analysis_plan_sha256=str(values["analysis_plan_sha256"]),
            analyzer_metadata_sha256=str(values["analyzer_metadata_sha256"]),
            request_sha256=stable_digest(request),
            configuration_sha256=configuration.digest,
            limits_sha256=self.limits.digest,
            status="complete",
            timed_out=False,
            stdout=_stream_receipt(stdout),
            stderr=_stream_receipt(b""),
            isolation=ToolIsolationReceipt(
                image=self.image,
                image_id="sha256:" + "d" * 64,
            ),
            returncode=0,
            output_sha256=stable_digest(result),
            warnings=tuple(result["warnings"]),
        )
        return NativeInventoryToolRun(result=dict(result), receipt=receipt)


class _FailedNativeExecutor(_OwnedNativeExecutor):
    def run_native_inventory(self, artifact: Path, **values: object):
        complete = super().run_native_inventory(artifact, **values)
        receipt = dataclasses.replace(
            complete.receipt,
            status="failed",
            timed_out=True,
            returncode=137,
            output_sha256=None,
            reason="adapter execution timed out",
            warnings=(),
        )
        return NativeInventoryToolRun(result=None, receipt=receipt)


class _MismatchedNativeExecutor(_OwnedNativeExecutor):
    def run_native_inventory(self, artifact: Path, **values: object):
        complete = super().run_native_inventory(artifact, **values)
        receipt = dataclasses.replace(
            complete.receipt,
            artifact_sha256="e" * 64,
        )
        return NativeInventoryToolRun(result=complete.result, receipt=receipt)


def _ghidra_result(
    artifact: Path,
    *,
    artifact_format: str,
    source_reference: str,
    configuration: GhidraConfiguration,
    decompile_status: str,
) -> dict[str, object]:
    artifact_bytes = artifact.read_bytes()
    artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
    documents = _ghidra_documents(
        artifact_sha256,
        decompile_status=decompile_status,
    )
    documents["binary.json"]["name"] = artifact.name
    documents["binary.json"]["format"] = {
        "elf": "Executable and Linking Format (ELF)",
        "pe": "Portable Executable (PE)",
    }.get(artifact_format, artifact_format)
    records: list[dict[str, object]] = []
    for relative, document in sorted(documents.items()):
        payload = (canonical_json(document) + "\n").encode("utf-8")
        records.append(
            {
                "path": relative,
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "document": document,
            }
        )
    warnings = (
        []
        if decompile_status == "complete"
        else [f"Ghidra decompilation status {decompile_status}: 1 function(s)"]
    )
    return ghidra_v1.validate_result_document(
        {
            "schema_version": ghidra_v1.RESULT_SCHEMA,
            "adapter_name": "ghidra.headless",
            "adapter_version": "1",
            "status": "complete",
            "artifact": {
                "source_reference": source_reference,
                "sha256": artifact_sha256,
                "format": artifact_format,
                "size": len(artifact_bytes),
            },
            "exporter_sha256": configuration.exporter_sha256,
            "ghidra_version": configuration.ghidra_version,
            "limits": {
                "max_artifacts": configuration.max_artifacts,
                "max_document_bytes": configuration.max_document_bytes,
                "max_total_bytes": configuration.max_total_bytes,
                "max_path_bytes": configuration.max_path_bytes,
            },
            "documents": records,
            "warnings": warnings,
        }
    )


class _OwnedGhidraExecutor(_OwnedNativeExecutor):
    decompile_status = "complete"

    def run_ghidra(self, artifact: Path, **values: object) -> GhidraToolRun:
        configuration = values["configuration"]
        if not isinstance(configuration, GhidraConfiguration):
            raise TypeError("expected GhidraConfiguration")
        source_reference = str(values["source_reference"])
        artifact_format = str(values["artifact_format"])
        request = configuration.request(
            source_reference=source_reference,
            artifact_sha256=str(values["expected_sha256"]),
            artifact_format=artifact_format,
            artifact_size=artifact.stat().st_size,
        )
        result = _ghidra_result(
            artifact,
            artifact_format=artifact_format,
            source_reference=source_reference,
            configuration=configuration,
            decompile_status=self.decompile_status,
        )
        stdout = (canonical_json(result) + "\n").encode("utf-8")
        receipt = ToolRunReceipt(
            adapter_name="ghidra.headless",
            adapter_version="1",
            adapter_sha256=hashlib.sha256(
                Path(ghidra_v1.__file__).read_bytes()
            ).hexdigest(),
            artifact_sha256=str(values["expected_sha256"]),
            artifact_format=artifact_format,
            artifact_size=artifact.stat().st_size,
            analysis_request_sha256=str(values["analysis_request_sha256"]),
            analysis_plan_sha256=str(values["analysis_plan_sha256"]),
            analyzer_metadata_sha256=str(values["analyzer_metadata_sha256"]),
            request_sha256=stable_digest(request),
            configuration_sha256=configuration.digest,
            limits_sha256=self.limits.digest,
            status="complete",
            timed_out=False,
            stdout=_stream_receipt(stdout),
            stderr=_stream_receipt(b""),
            isolation=ToolIsolationReceipt(
                image=self.image,
                image_id="sha256:" + "a" * 64,
                profile="ghidra-export-v1",
                filesystem_scope=("adapter", "exporter", "input", "request"),
            ),
            returncode=0,
            output_sha256=stable_digest(result),
            warnings=tuple(result["warnings"]),
        )
        return GhidraToolRun(result=result, receipt=receipt)


class _PartialGhidraExecutor(_OwnedGhidraExecutor):
    decompile_status = "timed_out"


class _FailedGhidraExecutor(_OwnedGhidraExecutor):
    def run_ghidra(self, artifact: Path, **values: object) -> GhidraToolRun:
        complete = super().run_ghidra(artifact, **values)
        receipt = dataclasses.replace(
            complete.receipt,
            status="failed",
            timed_out=True,
            returncode=137,
            output_sha256=None,
            reason="Ghidra adapter execution timed out",
            warnings=(),
        )
        return GhidraToolRun(result=None, receipt=receipt)


class _MismatchedGhidraExecutor(_OwnedGhidraExecutor):
    def run_ghidra(self, artifact: Path, **values: object) -> GhidraToolRun:
        complete = super().run_ghidra(artifact, **values)
        receipt = dataclasses.replace(
            complete.receipt,
            analysis_plan_sha256="e" * 64,
        )
        return GhidraToolRun(result=complete.result, receipt=receipt)


class _MutatedGhidraExecutor(_OwnedGhidraExecutor):
    def run_ghidra(self, artifact: Path, **values: object) -> GhidraToolRun:
        complete = super().run_ghidra(artifact, **values)
        assert complete.result is not None
        complete.result["documents"][0]["document"]["format"] = "tampered"
        return complete


def collection_batch() -> CollectionBatch:
    raw_payload = b'{"address":"192.0.2.10","domain":"example.test"}'
    digest = hashlib.sha256(raw_payload).hexdigest()
    metadata = CollectorMetadata(
        name="test.fixture",
        version="1",
        seed_kinds=("domain",),
        mode="passive",
        network_required=False,
        description="Deterministic local fixture collector.",
    )
    seed = Entity(
        "domain",
        "example.test",
        "example.test",
        {"source": "fixture"},
    )
    address = Entity(
        "ip",
        "192.0.2.10",
        "192.0.2.10",
        {"version": 4},
    )
    observation = Observation(
        collector=metadata.name,
        version=metadata.version,
        mode="passive",
        source_uri="urn:test:fixture:example.test",
        retrieved_at="2026-07-31T04:30:00Z",
        raw_sha256=digest,
        properties={"media_type": "application/json"},
    )
    relationship = Relationship(
        source_id=seed.id,
        predicate="resolves-to",
        target_id=address.id,
        properties={"record_type": "A"},
    )
    finding = Finding(
        title="Public address observed",
        category="network.exposure",
        status="confirmed",
        severity="informational",
        entity_ids=(seed.id, address.id),
        evidence_ids=(observation.id,),
        details="The fixture associates the domain with a documentation address.",
    )
    return CollectionBatch(
        collector=metadata,
        seed=seed,
        observation=observation,
        entities=(address,),
        relationships=(relationship,),
        findings=(finding,),
        raw_payload=raw_payload,
        raw_media_type="application/json",
        warnings=("fixture warning",),
        continuation="fixture-next",
    )


class IntelligenceOperationsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_list_cases_is_empty_then_returns_stable_validated_summaries(
        self,
    ) -> None:
        self.assertEqual(list_cases(self.workspace), ())
        with CaseStore.create(self.workspace, "Zulu Case"):
            pass
        with CaseStore.create(self.workspace, "Alpha Case") as alpha:
            alpha.add_entity(Entity("domain", "example.test", "Example"))

        ignored = self.workspace / "cases" / "not-a-case"
        ignored.mkdir()
        (self.workspace / "cases" / "README.txt").write_text(
            "ignored",
            encoding="utf-8",
        )

        summaries = list_cases(self.workspace)

        self.assertEqual(
            [summary["case_slug"] for summary in summaries],
            ["alpha-case", "zulu-case"],
        )
        self.assertEqual(summaries[0]["counts"]["entities"], 1)
        self.assertEqual(summaries[1]["counts"]["entities"], 0)

    def test_list_cases_rejects_symlink_entries(self) -> None:
        with CaseStore.create(self.workspace, "Real Case"):
            pass
        cases = self.workspace / "cases"
        (cases / "linked-case").symlink_to(
            cases / "real-case",
            target_is_directory=True,
        )

        with self.assertRaisesRegex(ValueError, "symlink"):
            list_cases(self.workspace)

    def test_commit_batch_preserves_raw_provenance_and_graph_links(self) -> None:
        batch = collection_batch()
        with CaseStore.create(self.workspace, "Collection") as case:
            first = commit_collection_batch(case, batch)
            second = commit_collection_batch(case, batch)
            graph = case.export_graph()
            counts = case.summary()["counts"]

            self.assertEqual(first, second)
            self.assertEqual(first["collector"], batch.collector.name)
            self.assertEqual(first["observation_id"], batch.observation.id)
            self.assertEqual(first["raw_sha256"], batch.observation.raw_sha256)
            self.assertEqual(
                first["counts"],
                {"entities": 2, "relationships": 1, "findings": 1},
            )
            self.assertEqual(first["warnings"], ["fixture warning"])
            self.assertEqual(first["continuation"], "fixture-next")

            raw_path = case.root / first["raw_path"]
            self.assertEqual(raw_path.read_bytes(), batch.raw_payload)
            self.assertEqual(stat.S_IMODE(raw_path.stat().st_mode), 0o400)
            self.assertEqual(counts["entities"], 2)
            self.assertEqual(counts["relationships"], 1)
            self.assertEqual(counts["observations"], 1)
            self.assertEqual(counts["findings"], 1)
            self.assertEqual(counts["entity_evidence_links"], 2)
            self.assertEqual(counts["relationship_evidence_links"], 1)
            self.assertEqual(counts["finding_evidence_links"], 1)
            self.assertEqual(
                graph["findings"][0]["evidence_ids"],
                [batch.observation.id],
            )

    def test_commit_failure_rolls_back_all_graph_records(self) -> None:
        batch = collection_batch()
        with CaseStore.create(self.workspace, "Rollback") as case:
            with mock.patch.object(
                case,
                "add_relationship",
                side_effect=RuntimeError("forced relationship failure"),
            ):
                with self.assertRaisesRegex(RuntimeError, "forced"):
                    commit_collection_batch(case, batch)

            counts = case.summary()["counts"]
            self.assertEqual(counts["entities"], 0)
            self.assertEqual(counts["relationships"], 0)
            self.assertEqual(counts["observations"], 0)
            self.assertEqual(counts["findings"], 0)
            self.assertEqual(counts["entity_evidence_links"], 0)
            self.assertEqual(counts["relationship_evidence_links"], 0)

    def test_commit_failure_does_not_leave_orphaned_raw_payload(self) -> None:
        batch = collection_batch()
        with CaseStore.create(self.workspace, "Raw Rollback") as case:
            with mock.patch.object(
                case,
                "add_relationship",
                side_effect=RuntimeError("forced relationship failure"),
            ):
                with self.assertRaises(RuntimeError):
                    commit_collection_batch(case, batch)

            raw_path = (
                case.root / "raw" / batch.collector.name / batch.observation.raw_sha256
            )
            self.assertFalse(raw_path.exists())

    def test_artifact_ingest_list_show_and_idempotent_graph_attachment(
        self,
    ) -> None:
        source = self.workspace / "sample.txt"
        payload = b"small supplied artifact\n"
        source.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()

        with CaseStore.create(self.workspace, "Artifacts") as case:
            first = ingest_case_artifact(
                case,
                source,
                source_uri="file:///fixtures/sample.txt",
                clock=fixed_clock,
            )
            second = ingest_case_artifact(
                case,
                source,
                source_uri="file:///fixtures/sample.txt",
                clock=fixed_clock,
            )

            self.assertEqual(first, second)
            self.assertEqual(first["artifact"]["sha256"], digest)
            self.assertEqual(first["entity"]["key"], f"sha256:{digest}")
            stored = case.root / first["artifact"]["stored_path"]
            self.assertEqual(stored.read_bytes(), payload)

            listed = list_case_artifacts(case)
            self.assertEqual(listed, (first["entity"],))
            self.assertEqual(get_case_artifact(case, digest), first["entity"])
            self.assertEqual(
                get_case_artifact(case, f"sha256:{digest}"),
                first["entity"],
            )
            self.assertEqual(
                get_case_artifact(case, first["entity"]["id"]),
                first["entity"],
            )
            counts = case.summary()["counts"]
            self.assertEqual(counts["entities"], 1)
            self.assertEqual(counts["observations"], 1)
            self.assertEqual(counts["entity_evidence_links"], 1)

    def test_artifact_static_analysis_bridge_without_ghidra(self) -> None:
        source = self.workspace / "tiny-safe.sh"
        source.write_bytes(b"#!/bin/sh\nprintf '%s\\n' safe\n")

        with CaseStore.create(self.workspace, "Static Analysis") as case:
            ingested = ingest_case_artifact(
                case,
                source,
                source_uri="file:///fixtures/tiny-safe.sh",
                clock=fixed_clock,
            )
            digest = ingested["artifact"]["sha256"]
            first = analyse_case_artifact(
                case,
                digest,
                ghidra=False,
                clock=fixed_clock,
            )
            second = analyse_case_artifact(
                case,
                digest,
                ghidra=False,
                clock=fixed_clock,
            )

            self.assertEqual(first, second)
            self.assertEqual(
                first["ghidra"],
                {"selected": False, "available": False},
            )
            self.assertEqual(first["analysis"]["kind"], "analysis")
            inventory = first["analysis"]["properties"]["inventory"]
            self.assertEqual(inventory["format"], "script")
            self.assertEqual(inventory["sha256"], digest)

            analysis_path = case.root / first["raw_path"]
            analysis_payload = strict_json_loads(analysis_path.read_bytes())
            self.assertEqual(
                analysis_payload["schema_version"],
                "resurgam.artifact-analysis-run.v2",
            )
            stable_result = analysis_payload["result"]
            self.assertEqual(
                stable_result["schema_version"],
                "resurgam.artifact-analysis.v3",
            )
            self.assertEqual(stable_result["artifact"]["sha256"], digest)
            self.assertEqual(analysis_payload["result_sha256"], first["result_sha256"])
            output = case.root / first["analysis"]["properties"]["output_path"]
            self.assertEqual(output.name, first["result_sha256"])
            self.assertEqual(output.parent.name, first["result_sha256"][:2])
            self.assertTrue((output / "static" / "binary.json").is_file())
            self.assertTrue((output / "static" / "strings.json").is_file())
            self.assertTrue((output / "receipts" / "static.json").is_file())
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o500)
            self.assertEqual(
                stat.S_IMODE((output / "static" / "binary.json").stat().st_mode),
                0o400,
            )
            self.assertFalse(first["normalization"]["selected"])
            self.assertEqual(len(first["tool_runs"]), 1)
            self.assertEqual(first["tool_runs"][0]["analyzer"], "resurgam.static")
            self.assertEqual(first["tool_runs"][0]["output_root"], "static")
            self.assertEqual(
                first["tool_runs"][0]["receipt"]["isolation"]["backend"],
                "in-process",
            )
            self.assertEqual(
                stable_result["output"]["sha256"],
                first["output_sha256"],
            )

            graph = case.export_graph()
            analysis_id = first["analysis"]["id"]
            relationships = [
                record
                for record in graph["relationships"]
                if record["predicate"] == "analysed-by"
            ]
            self.assertEqual(len(relationships), 1)
            self.assertEqual(
                relationships[0]["source_id"],
                ingested["entity"]["id"],
            )
            self.assertEqual(relationships[0]["target_id"], analysis_id)
            self.assertIn(
                {
                    "entity_id": analysis_id,
                    "evidence_id": first["observation_id"],
                },
                graph["evidence_links"]["entities"],
            )
            self.assertIn(
                {
                    "relationship_id": relationships[0]["id"],
                    "evidence_id": first["observation_id"],
                },
                graph["evidence_links"]["relationships"],
            )
            counts = case.summary()["counts"]
            self.assertEqual(counts["entities"], 2)
            self.assertEqual(counts["relationships"], 1)
            self.assertEqual(counts["observations"], 2)

    def test_analysis_commit_failure_cleans_only_new_publications(self) -> None:
        source = self.workspace / "tiny-safe.sh"
        source.write_bytes(b"#!/bin/sh\nprintf '%s\\n' safe\n")

        with CaseStore.create(self.workspace, "Analysis Rollback") as case:
            ingested = ingest_case_artifact(case, source, clock=fixed_clock)
            digest = ingested["artifact"]["sha256"]
            with mock.patch.object(
                case,
                "add_relationship",
                side_effect=RuntimeError("forced analysis failure"),
            ):
                with self.assertRaisesRegex(RuntimeError, "forced analysis"):
                    analyse_case_artifact(case, digest, clock=fixed_clock)

            objects = case.root / "analysis" / "sha256"
            published = [
                path
                for prefix in objects.iterdir()
                if prefix.is_dir()
                for path in prefix.iterdir()
            ]
            self.assertEqual(published, [])
            self.assertEqual(
                list((case.root / "analysis" / ".staging").iterdir()),
                [],
            )
            raw = case.root / "raw" / "analysis.artifact"
            self.assertEqual(list(raw.iterdir()) if raw.exists() else [], [])

            successful = analyse_case_artifact(case, digest, clock=fixed_clock)
            output = case.root / successful["analysis"]["properties"]["output_path"]
            with mock.patch.object(
                case,
                "add_relationship",
                side_effect=RuntimeError("forced repeat failure"),
            ):
                with self.assertRaisesRegex(RuntimeError, "forced repeat"):
                    analyse_case_artifact(case, digest, clock=fixed_clock)
            self.assertTrue((output / "static" / "binary.json").is_file())

    def test_isolated_elf_inventory_materialises_receipt_bound_native_graph(
        self,
    ) -> None:
        source = self.workspace / "owned-native"
        source.write_bytes(_elf64_with_symbols() + b"hello-owned-binary\x00")

        with CaseStore.create(self.workspace, "Owned Native Analysis") as case:
            ingested = ingest_case_artifact(case, source, clock=fixed_clock)
            digest = ingested["artifact"]["sha256"]
            with mock.patch(
                "resurgam.intelligence.operations.ToolExecutor",
                _OwnedNativeExecutor,
            ):
                first = analyse_case_artifact(
                    case,
                    digest,
                    tool_image="resurgam-sandbox:test",
                    clock=fixed_clock,
                )
                second = analyse_case_artifact(
                    case,
                    digest,
                    tool_image="resurgam-sandbox:test",
                    clock=fixed_clock,
                )

            self.assertEqual(second, first)
            self.assertTrue(first["normalization"]["selected"])
            self.assertEqual(
                first["tool_runs"][0]["analyzer"], "resurgam.native-inventory"
            )
            tool_run = first["tool_runs"][0]
            receipt = tool_run["receipt"]
            self.assertEqual(tool_run["output_root"], "static")
            self.assertEqual(
                stable_digest(tool_run["request"]),
                receipt["analysis_request_sha256"],
            )
            self.assertEqual(
                stable_digest(tool_run["plan"]),
                receipt["analysis_plan_sha256"],
            )
            self.assertEqual(
                stable_digest(tool_run["analyzer_metadata"]),
                receipt["analyzer_metadata_sha256"],
            )
            self.assertEqual(
                receipt["schema_version"],
                "resurgam.tool-run-receipt.v1",
            )
            self.assertEqual(receipt["status"], "complete")
            self.assertEqual(receipt["artifact"]["sha256"], digest)
            self.assertEqual(receipt["isolation"]["backend"], "docker")
            self.assertTrue(receipt["isolation"]["network_disabled"])
            self.assertTrue(receipt["isolation"]["read_only_root"])
            self.assertEqual(
                receipt["isolation"]["profile"],
                "native-inventory-v1",
            )
            self.assertEqual(
                receipt["isolation"]["filesystem_scope"],
                ["adapter", "input", "request"],
            )

            output = case.root / first["analysis"]["properties"]["output_path"]
            for relative in (
                "static/binary.json",
                "static/functions.json",
                "static/imports.json",
                "static/strings.json",
                "static/result.json",
                "receipts/static.json",
            ):
                self.assertTrue((output / relative).is_file(), relative)
            self.assertEqual(
                strict_json_loads((output / "receipts" / "static.json").read_bytes()),
                receipt,
            )

            graph = case.export_graph()
            native_entities = [
                entity
                for entity in graph["entities"]
                if entity["kind"].startswith("native-")
            ]
            self.assertIn("owned_function", {item["label"] for item in native_entities})
            self.assertIn("puts", {item["label"] for item in native_entities})
            self.assertIn(
                "hello-owned-binary",
                {item["label"] for item in native_entities},
            )
            self.assertFalse(
                any(item["kind"].startswith("behaviour") for item in native_entities)
            )

            normalized_entity_ids = set(first["normalization"]["entity_ids"])
            normalized_relationship_ids = set(
                first["normalization"]["relationship_ids"]
            )
            entity_links = {
                (item["entity_id"], item["evidence_id"])
                for item in graph["evidence_links"]["entities"]
            }
            relationship_links = {
                (item["relationship_id"], item["evidence_id"])
                for item in graph["evidence_links"]["relationships"]
            }
            self.assertTrue(
                all(
                    (identifier, first["observation_id"]) in entity_links
                    for identifier in normalized_entity_ids
                )
            )
            self.assertTrue(
                all(
                    (identifier, first["observation_id"]) in relationship_links
                    for identifier in normalized_relationship_ids
                )
            )
            for entity in native_entities:
                for provenance in entity["properties"]["provenance"]:
                    self.assertEqual(
                        provenance["analysis_result_sha256"],
                        first["result_sha256"],
                    )
                    self.assertEqual(
                        provenance["run_receipt_sha256"],
                        tool_run["receipt_sha256"],
                    )
                    self.assertEqual(
                        provenance["output_manifest_sha256"],
                        tool_run["output_manifest_sha256"],
                    )

    def test_failed_isolated_run_retains_an_immutable_evidence_receipt(self) -> None:
        source = self.workspace / "owned-failing-native"
        source.write_bytes(_elf64_with_symbols())

        with CaseStore.create(self.workspace, "Failed Native Analysis") as case:
            ingested = ingest_case_artifact(case, source, clock=fixed_clock)
            digest = ingested["artifact"]["sha256"]
            with (
                mock.patch(
                    "resurgam.intelligence.operations.ToolExecutor",
                    _FailedNativeExecutor,
                ),
                self.assertRaisesRegex(
                    ValueError,
                    "adapter execution timed out.*evidence observation_",
                ),
            ):
                analyse_case_artifact(case, digest, clock=fixed_clock)

            raw_files = list((case.root / "raw" / "analysis.tool-run").iterdir())
            self.assertEqual(len(raw_files), 1)
            receipt = strict_json_loads(raw_files[0].read_bytes())
            self.assertEqual(receipt["status"], "failed")
            self.assertTrue(receipt["timed_out"])
            self.assertEqual(
                hashlib.sha256(raw_files[0].read_bytes()).hexdigest(),
                raw_files[0].name,
            )
            self.assertEqual(
                list((case.root / "analysis" / "sha256").iterdir()),
                [],
            )

            graph = case.export_graph()
            failed_observations = [
                item
                for item in graph["observations"]
                if item["collector"] == "analysis.tool-run"
            ]
            self.assertEqual(len(failed_observations), 1)
            self.assertIn(
                {
                    "entity_id": ingested["entity"]["id"],
                    "evidence_id": failed_observations[0]["id"],
                },
                graph["evidence_links"]["entities"],
            )

    def test_isolated_run_receipt_must_match_the_exact_routed_call(self) -> None:
        source = self.workspace / "owned-mismatched-native"
        source.write_bytes(_elf64_with_symbols())

        with CaseStore.create(self.workspace, "Mismatched Native Receipt") as case:
            ingested = ingest_case_artifact(case, source, clock=fixed_clock)
            with (
                mock.patch(
                    "resurgam.intelligence.operations.ToolExecutor",
                    _MismatchedNativeExecutor,
                ),
                self.assertRaisesRegex(
                    ValueError,
                    "not bound to the routed call: artifact_sha256",
                ),
            ):
                analyse_case_artifact(
                    case,
                    ingested["artifact"]["sha256"],
                    clock=fixed_clock,
                )

            self.assertEqual(case.summary()["counts"]["observations"], 1)
            self.assertEqual(
                list((case.root / "analysis" / "sha256").iterdir()),
                [],
            )

    def test_static_and_ghidra_configurations_cannot_overwrite_each_other(
        self,
    ) -> None:
        # PE stays on the dependency-light static fallback, which isolates this
        # test from the ELF inventory route while exercising isolated Ghidra.
        source = self.workspace / "fixture.exe"
        payload = bytearray(128)
        payload[:2] = b"MZ"
        payload[60:64] = (64).to_bytes(4, "little")
        payload[64:68] = b"PE\x00\x00"
        payload[68:70] = (0x8664).to_bytes(2, "little")
        source.write_bytes(payload)

        with CaseStore.create(self.workspace, "Separated Analyses") as case:
            ingested = ingest_case_artifact(case, source, clock=fixed_clock)
            digest = ingested["artifact"]["sha256"]
            static_only = analyse_case_artifact(case, digest, clock=fixed_clock)
            with mock.patch(
                "resurgam.intelligence.operations.ToolExecutor",
                side_effect=_OwnedGhidraExecutor,
            ) as executor_factory:
                ghidra_ten = analyse_case_artifact(
                    case,
                    digest,
                    ghidra=True,
                    ghidra_timeout=10,
                    ghidra_image="resurgam-ghidra:test",
                    clock=fixed_clock,
                )
                ghidra_twenty = analyse_case_artifact(
                    case,
                    digest,
                    ghidra=True,
                    ghidra_timeout=20,
                    ghidra_image="resurgam-ghidra:test",
                    clock=fixed_clock,
                )
            self.assertEqual(
                [
                    call.kwargs["limits"].open_files
                    for call in executor_factory.call_args_list
                ],
                [4096, 4096],
            )
            repeated_static = analyse_case_artifact(case, digest, clock=fixed_clock)

            self.assertEqual(repeated_static, static_only)
            self.assertEqual(
                len(
                    {
                        static_only["result_sha256"],
                        ghidra_ten["result_sha256"],
                        ghidra_twenty["result_sha256"],
                    }
                ),
                3,
            )
            static_path = (
                case.root / static_only["analysis"]["properties"]["output_path"]
            )
            ten_path = case.root / ghidra_ten["analysis"]["properties"]["output_path"]
            twenty_path = (
                case.root / ghidra_twenty["analysis"]["properties"]["output_path"]
            )
            decompiled = Path("ghidra/decompiled/function_ram_0x1000.json")
            self.assertFalse((static_path / decompiled).exists())
            self.assertTrue((ten_path / decompiled).is_file())
            self.assertTrue((twenty_path / decompiled).is_file())
            self.assertEqual(ghidra_ten["ghidra"]["output_root"], "ghidra")
            self.assertEqual(ghidra_ten["ghidra"]["status"], "complete")
            self.assertTrue(ghidra_ten["ghidra"]["isolated"])
            self.assertEqual(
                ghidra_ten["ghidra"]["image_id"],
                "sha256:" + "a" * 64,
            )
            self.assertIn(decompiled.as_posix(), ghidra_ten["ghidra"]["artifacts"])

            ghidra_tool_run = ghidra_ten["tool_runs"][1]
            self.assertEqual(ghidra_tool_run["analyzer"], "ghidra.headless")
            self.assertEqual(
                ghidra_tool_run["receipt"]["isolation"]["profile"],
                "ghidra-export-v1",
            )
            self.assertEqual(
                ghidra_tool_run["receipt"]["isolation"]["filesystem_scope"],
                ["adapter", "exporter", "input", "request"],
            )
            self.assertTrue(ghidra_tool_run["receipt"]["isolation"]["network_disabled"])
            self.assertEqual(
                strict_json_loads((ten_path / "receipts" / "ghidra.json").read_bytes()),
                ghidra_tool_run["receipt"],
            )

            ghidra_analysis_result = next(
                result
                for result in ghidra_ten["analysis"]["properties"]["analyzer_results"]
                if result["analyzer_name"] == "ghidra.headless"
            )
            self.assertEqual(ghidra_analysis_result["status"], "complete")
            self.assertEqual(
                ghidra_analysis_result["completed_capabilities"],
                ghidra_analysis_result["requested_capabilities"],
            )
            graph = case.export_graph()
            ghidra_provenance = [
                provenance
                for entity in graph["entities"]
                if entity["kind"] == "native-function"
                for provenance in entity["properties"]["provenance"]
                if provenance["tool"]["name"] == "ghidra.headless"
                and provenance["analysis_result_sha256"] == ghidra_ten["result_sha256"]
            ]
            self.assertEqual(len(ghidra_provenance), 1)
            self.assertEqual(
                ghidra_provenance[0]["tool"],
                {
                    "name": "ghidra.headless",
                    "version": "12.1.2",
                    "sha256": "a" * 64,
                },
            )
            self.assertEqual(
                ghidra_provenance[0]["configuration_sha256"],
                ghidra_tool_run["receipt"]["configuration_sha256"],
            )
            self.assertEqual(
                ghidra_provenance[0]["run_receipt_sha256"],
                ghidra_tool_run["receipt_sha256"],
            )
            self.assertEqual(
                ghidra_provenance[0]["output_manifest_sha256"],
                ghidra_tool_run["output_manifest_sha256"],
            )
            # Artifact + three analysis records + two receipt-distinct Ghidra
            # function/CFG entity pairs. Different resource configurations
            # deliberately preserve distinct graph provenance.
            self.assertEqual(case.summary()["counts"]["entities"], 8)

    def test_ghidra_decompilation_warning_is_published_as_partial(self) -> None:
        source = self.workspace / "partial.exe"
        payload = bytearray(128)
        payload[:2] = b"MZ"
        payload[60:64] = (64).to_bytes(4, "little")
        payload[64:68] = b"PE\x00\x00"
        payload[68:70] = (0x8664).to_bytes(2, "little")
        source.write_bytes(payload)

        with CaseStore.create(self.workspace, "Partial Ghidra") as case:
            ingested = ingest_case_artifact(case, source, clock=fixed_clock)
            with mock.patch(
                "resurgam.intelligence.operations.ToolExecutor",
                _PartialGhidraExecutor,
            ):
                result = analyse_case_artifact(
                    case,
                    ingested["artifact"]["sha256"],
                    ghidra=True,
                    ghidra_image="resurgam-ghidra:test",
                    clock=fixed_clock,
                )

            self.assertEqual(result["ghidra"]["status"], "partial")
            self.assertIn(
                "Ghidra decompilation status timed_out: 1 function(s)",
                result["ghidra"]["warnings"],
            )
            analysis_result = next(
                item
                for item in result["analysis"]["properties"]["analyzer_results"]
                if item["analyzer_name"] == "ghidra.headless"
            )
            self.assertEqual(analysis_result["status"], "partial")
            self.assertEqual(
                analysis_result["reason"],
                "one or more Ghidra decompilations were incomplete",
            )
            self.assertNotIn(
                "native.decompile",
                analysis_result["completed_capabilities"],
            )
            self.assertEqual(
                set(analysis_result["completed_capabilities"]),
                {"native.call-graph", "native.control-flow", "native.pcode"},
            )

    def test_failed_ghidra_run_retains_typed_receipt_evidence(self) -> None:
        source = self.workspace / "failed-ghidra.exe"
        payload = bytearray(128)
        payload[:2] = b"MZ"
        payload[60:64] = (64).to_bytes(4, "little")
        payload[64:68] = b"PE\x00\x00"
        payload[68:70] = (0x8664).to_bytes(2, "little")
        source.write_bytes(payload)

        with CaseStore.create(self.workspace, "Failed Ghidra") as case:
            ingested = ingest_case_artifact(case, source, clock=fixed_clock)
            with (
                mock.patch(
                    "resurgam.intelligence.operations.ToolExecutor",
                    _FailedGhidraExecutor,
                ),
                self.assertRaisesRegex(
                    ValueError,
                    "Ghidra adapter execution timed out.*evidence observation_",
                ),
            ):
                analyse_case_artifact(
                    case,
                    ingested["artifact"]["sha256"],
                    ghidra=True,
                    ghidra_image="resurgam-ghidra:test",
                    clock=fixed_clock,
                )

            raw_files = list((case.root / "raw" / "analysis.tool-run").iterdir())
            self.assertEqual(len(raw_files), 1)
            receipt = strict_json_loads(raw_files[0].read_bytes())
            self.assertEqual(receipt["adapter"]["name"], "ghidra.headless")
            self.assertEqual(receipt["status"], "failed")
            self.assertEqual(
                receipt["isolation"]["profile"],
                "ghidra-export-v1",
            )
            self.assertTrue(receipt["timed_out"])
            self.assertEqual(
                hashlib.sha256(raw_files[0].read_bytes()).hexdigest(),
                raw_files[0].name,
            )
            self.assertEqual(
                list((case.root / "analysis" / "sha256").iterdir()),
                [],
            )

    def test_ghidra_receipt_and_result_mutation_fail_closed(self) -> None:
        source = self.workspace / "tampered-ghidra.exe"
        payload = bytearray(128)
        payload[:2] = b"MZ"
        payload[60:64] = (64).to_bytes(4, "little")
        payload[64:68] = b"PE\x00\x00"
        payload[68:70] = (0x8664).to_bytes(2, "little")
        source.write_bytes(payload)

        for executor, message in (
            (_MismatchedGhidraExecutor, "analysis_plan_sha256"),
            (_MutatedGhidraExecutor, "invalid size|invalid digest"),
        ):
            with (
                self.subTest(executor=executor.__name__),
                CaseStore.create(
                    self.workspace,
                    f"Rejected {executor.__name__}",
                ) as case,
            ):
                ingested = ingest_case_artifact(case, source, clock=fixed_clock)
                with (
                    mock.patch(
                        "resurgam.intelligence.operations.ToolExecutor",
                        executor,
                    ),
                    self.assertRaisesRegex(ValueError, message),
                ):
                    analyse_case_artifact(
                        case,
                        ingested["artifact"]["sha256"],
                        ghidra=True,
                        ghidra_image="resurgam-ghidra:test",
                        clock=fixed_clock,
                    )
                self.assertEqual(case.summary()["counts"]["observations"], 1)
                self.assertEqual(
                    list((case.root / "analysis" / "sha256").iterdir()),
                    [],
                )

    def test_ghidra_isolated_path_rejects_inapplicable_formats(self) -> None:
        source = self.workspace / "fixture.txt"
        source.write_text("plain text", encoding="utf-8")
        with CaseStore.create(self.workspace, "Rejected Ghidra Route") as case:
            ingested = ingest_case_artifact(case, source, clock=fixed_clock)
            with mock.patch(
                "resurgam.intelligence.operations.ToolExecutor"
            ) as executor:
                with self.assertRaisesRegex(ValueError, "route is unavailable"):
                    analyse_case_artifact(
                        case,
                        ingested["artifact"]["sha256"],
                        ghidra=True,
                        clock=fixed_clock,
                    )
            executor.assert_not_called()

    def test_artifact_identity_is_canonical_across_source_names(self) -> None:
        payload = b"console.log('same bytes');\n"
        javascript = self.workspace / "same.js"
        generic = self.workspace / "same.bin"
        javascript.write_bytes(payload)
        generic.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()

        with CaseStore.create(self.workspace, "Canonical Artifacts") as case:
            first = ingest_case_artifact(
                case,
                javascript,
                source_uri="file:///fixtures/same.js",
                clock=fixed_clock,
            )
            second = ingest_case_artifact(
                case,
                generic,
                source_uri="file:///fixtures/same.bin",
                clock=fixed_clock,
            )

            self.assertEqual(first["entity"], second["entity"])
            self.assertEqual(first["artifact"], second["artifact"])
            self.assertEqual(first["source_identification"]["format"], "javascript")
            self.assertEqual(second["source_identification"]["format"], "text")
            self.assertEqual(list_case_artifacts(case), (first["entity"],))
            self.assertEqual(get_case_artifact(case, digest), first["entity"])

            graph = case.export_graph()
            evidence = [
                link
                for link in graph["evidence_links"]["entities"]
                if link["entity_id"] == first["entity"]["id"]
            ]
            self.assertEqual(len(evidence), 2)
            self.assertEqual(case.summary()["counts"]["entities"], 1)
            self.assertEqual(case.summary()["counts"]["observations"], 2)


if __name__ == "__main__":
    unittest.main()
