from __future__ import annotations

import hashlib
import json
import os
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from resurgam._json import canonical_json
from resurgam.intelligence import CaseStore
from resurgam.intelligence.artifacts import ArtifactStore
from resurgam.intelligence.operations import (
    ingest_case_artifact,
    plan_case_reconstruction,
)
from resurgam.intelligence.reconstruction import (
    MAX_SCHEMA_BYTES,
    CaseReconstructionPlan,
    ReconstructionBudgets,
    ReconstructionCaseInput,
    ReconstructionEligibility,
    ReconstructionInterface,
    ReconstructionProbeLimits,
    ReconstructionRunnerPolicy,
    ReconstructionSchemaInput,
    read_reconstruction_schema,
)


SCHEMA_BYTES = (
    b'{"type":"object","properties":{"x":{"type":"integer"}},'
    b'"required":["x"],"additionalProperties":false}\n'
)


class CaseReconstructionPlanningTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / "workspace"
        self.case = CaseStore.create(self.workspace, "planning")
        self.addCleanup(self.case.close)
        self.schema = ReconstructionSchemaInput.from_bytes(SCHEMA_BYTES)
        self.elf = self.root / "owned.elf"
        self.elf.write_bytes(_eligible_elf())
        added = ingest_case_artifact(self.case, self.elf)
        self.digest = str(added["artifact"]["sha256"])
        self.entity_id = str(added["entity"]["id"])

    def plan(self, reference: str | None = None) -> CaseReconstructionPlan:
        return plan_case_reconstruction(
            self.case,
            reference or self.digest,
            input_schema=self.schema,
        )

    def test_ready_plan_is_strict_deterministic_path_free_and_round_trips(
        self,
    ) -> None:
        before = _tree_snapshot(self.case.root)

        by_digest = self.plan()
        by_uri = self.plan(f"sha256:{self.digest}")
        by_entity = self.plan(self.entity_id)

        self.assertEqual(by_digest.status, "ready")
        self.assertEqual(by_digest.eligibility.status, "eligible")
        self.assertFalse(by_digest.to_dict()["execution_started"])
        self.assertEqual(by_digest.digest, by_uri.digest)
        self.assertEqual(by_digest.digest, by_entity.digest)
        self.assertEqual(
            CaseReconstructionPlan.from_dict(by_digest.to_dict()),
            by_digest,
        )
        rendered = canonical_json(by_digest.to_dict())
        self.assertNotIn(str(self.root), rendered)
        self.assertNotIn("stored_path", rendered)
        self.assertNotIn("command", rendered)
        self.assertEqual(_tree_snapshot(self.case.root), before)

    def test_plan_digest_binds_schema_budgets_policy_and_case_snapshot(self) -> None:
        baseline = self.plan()
        alternate_schema = ReconstructionSchemaInput.from_bytes(
            b'{"type": "integer"}\n'
        )
        alternate = plan_case_reconstruction(
            self.case,
            self.digest,
            input_schema=alternate_schema,
            budgets=ReconstructionBudgets(runs=17, seed=4),
            runner_policy=ReconstructionRunnerPolicy(image="reviewed/example:1"),
        )
        self.assertNotEqual(baseline.digest, alternate.digest)
        self.assertNotEqual(
            baseline.request.input_schema.sha256,
            alternate.request.input_schema.sha256,
        )

        second = self.root / "note.txt"
        second.write_text("case graph changes\n", encoding="utf-8")
        ingest_case_artifact(self.case, second)
        changed_snapshot = self.plan()
        self.assertNotEqual(baseline.request.case.case_graph_sha256, changed_snapshot.request.case.case_graph_sha256)
        self.assertNotEqual(baseline.digest, changed_snapshot.digest)

    def test_non_elf_architecture_truncation_and_object_type_are_not_applicable(
        self,
    ) -> None:
        samples: list[tuple[str, bytes, str]] = [
            ("plain.txt", b"not an executable\n", "only ELF"),
            (
                "aarch64.elf",
                _with_elf_field(_eligible_elf(), 18, (183).to_bytes(2, "little")),
                "x86-64",
            ),
            (
                "truncated.elf",
                b"\x7fELF\x02\x01\x01" + bytes(11) + (62).to_bytes(2, "little"),
                "truncated",
            ),
            (
                "no-program-header.elf",
                _with_elf_field(_eligible_elf(), 56, (0).to_bytes(2, "little")),
                "truncated",
            ),
            (
                "relocatable.elf",
                _with_elf_field(_eligible_elf(), 16, (1).to_bytes(2, "little")),
                "object type",
            ),
        ]
        for name, payload, reason in samples:
            with self.subTest(name=name):
                source = self.root / name
                source.write_bytes(payload)
                added = ingest_case_artifact(self.case, source)
                plan = self.plan(str(added["artifact"]["sha256"]))
                self.assertEqual(plan.status, "not-applicable")
                self.assertIn(reason, plan.reason)
                self.assertFalse(plan.to_dict()["execution_started"])

    def test_elf_requires_a_real_executable_entry_and_pie_interpreter(self) -> None:
        samples: list[tuple[str, bytes, str]] = [
            (
                "zero-entry.elf",
                _with_elf_field(_eligible_elf(), 24, bytes(8)),
                "entry point",
            ),
            (
                "data-load.elf",
                _with_elf_field(_eligible_elf(), 68, (4).to_bytes(4, "little")),
                "entry point",
            ),
            (
                "shared-object.elf",
                _with_elf_field(_eligible_elf(), 16, (3).to_bytes(2, "little")),
                "PIE interpreter",
            ),
            (
                "outside-file.elf",
                _with_elf_field(
                    _eligible_elf(),
                    72,
                    (10_000).to_bytes(8, "little"),
                ),
                "malformed",
            ),
            (
                "abi-version.elf",
                _with_elf_field(_eligible_elf(), 8, b"\x01"),
                "supported ABI",
            ),
            (
                "noncanonical-address.elf",
                _with_elf_field(
                    _with_elf_field(
                        _eligible_elf(),
                        24,
                        (0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "little"),
                    ),
                    80,
                    (0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "little"),
                ),
                "malformed",
            ),
            (
                "bad-alignment.elf",
                _with_elf_field(_eligible_elf(), 112, (3).to_bytes(8, "little")),
                "malformed",
            ),
            (
                "duplicate-interpreter.elf",
                _eligible_pie(duplicate_interpreter=True),
                "PIE interpreter",
            ),
        ]
        for name, payload, reason in samples:
            with self.subTest(name=name):
                source = self.root / name
                source.write_bytes(payload)
                added = ingest_case_artifact(self.case, source)
                plan = self.plan(str(added["artifact"]["sha256"]))
                self.assertEqual(plan.status, "not-applicable")
                self.assertIn(reason, plan.reason)

        pie = self.root / "pie.elf"
        pie.write_bytes(_eligible_pie())
        added = ingest_case_artifact(self.case, pie)
        self.assertEqual(
            self.plan(str(added["artifact"]["sha256"])).status,
            "ready",
        )

    def test_unsupported_interface_and_runner_policy_fail_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "stdin_json"):
            ReconstructionInterface(input_transport="argv_json")
        with self.assertRaisesRegex(ValueError, "Docker"):
            ReconstructionRunnerPolicy(backend="local")
        with self.assertRaisesRegex(ValueError, "linux/amd64"):
            ReconstructionRunnerPolicy(platform="linux/arm64")
        with self.assertRaisesRegex(ValueError, "timeout_seconds cannot exceed"):
            ReconstructionProbeLimits(timeout_seconds=3601)
        with self.assertRaisesRegex(ValueError, "multiplied"):
            ReconstructionBudgets(
                runs=100,
                probe_limits=ReconstructionProbeLimits(timeout_seconds=1000),
            )

    def test_detached_sibling_and_path_references_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "not attached"):
            self.plan("a" * 64)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.plan(str(self.elf))

        with CaseStore.create(self.workspace, "sibling") as sibling:
            source = self.root / "sibling.elf"
            source.write_bytes(_with_elf_field(_eligible_elf(), 24, b"ABCDEFGH"))
            added = ingest_case_artifact(sibling, source)
            sibling_digest = str(added["artifact"]["sha256"])
        with self.assertRaisesRegex(ValueError, "not attached"):
            self.plan(sibling_digest)

    def test_corrupt_writable_and_hard_linked_cas_objects_fail_closed(self) -> None:
        stored = (
            self.case.root
            / "artifacts"
            / "sha256"
            / self.digest[:2]
            / self.digest
        )
        linked = self.root / "extra-link"
        os.link(stored, linked)
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.plan()
        linked.unlink()

        stored.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.plan()
        stored.write_bytes(b"changed")
        stored.chmod(0o400)
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.plan()

    def test_schema_bytes_are_strict_bounded_and_complexity_limited(self) -> None:
        self.assertEqual(self.schema.size, len(SCHEMA_BYTES))
        self.assertEqual(self.schema.sha256, hashlib.sha256(SCHEMA_BYTES).hexdigest())
        with self.assertRaisesRegex(ValueError, "strict JSON"):
            ReconstructionSchemaInput.from_bytes(b'{"type":"object","type":"array"}')
        with self.assertRaisesRegex(ValueError, "between 1"):
            ReconstructionSchemaInput.from_bytes(b"x" * (MAX_SCHEMA_BYTES + 1))

        nested: dict[str, object] = {"type": "integer"}
        for _ in range(40):
            nested = {"type": "array", "items": nested}
        with self.assertRaisesRegex(ValueError, "depth"):
            ReconstructionSchemaInput.from_bytes(
                json.dumps(nested, separators=(",", ":")).encode("utf-8")
            )
        with self.assertRaisesRegex(ValueError, "strict JSON"):
            ReconstructionSchemaInput.from_bytes(b"[" * 2000 + b"]" * 2000)
        for keyword, value in (
            ("pattern", '"x"'),
            ("multipleOf", "2"),
            ("uniqueItems", "true"),
        ):
            with self.subTest(keyword=keyword):
                payload = (
                    '{"type":"string","'
                    + keyword
                    + '":'
                    + value
                    + "}"
                ).encode("utf-8")
                with self.assertRaisesRegex(ValueError, "unsupported keyword"):
                    ReconstructionSchemaInput.from_bytes(payload)
        with self.assertRaisesRegex(ValueError, "minLength cannot exceed"):
            ReconstructionSchemaInput.from_bytes(
                b'{"type":"string","minLength":10001}'
            )

    def test_schema_feasibility_is_bound_to_probe_input_limits(self) -> None:
        invalid_schemas = (
            b'{"type":"object","properties":{},'
            b'"additionalProperties":false,"minProperties":1}',
            b'{"type":"integer","minimum":0.1,"maximum":0.2}',
            b'{"type":"string","minLength":2,"enum":["x"]}',
            b'{"type":"array","minItems":1000,"items":'
            b'{"type":"array","minItems":1000,"items":{"type":"null"}}}',
        )
        for payload in invalid_schemas:
            with self.subTest(payload=payload):
                schema = ReconstructionSchemaInput.from_bytes(payload)
                with self.assertRaisesRegex(
                    ValueError,
                    "deterministic|required fields|numeric|enum|generated nodes|valid",
                ):
                    plan_case_reconstruction(
                        self.case,
                        self.digest,
                        input_schema=schema,
                    )

        schema = ReconstructionSchemaInput.from_bytes(
            b'{"type":"string","minLength":100}'
        )
        limits = ReconstructionProbeLimits(max_stdin_bytes=64)
        with self.assertRaisesRegex(ValueError, "max_stdin_bytes"):
            plan_case_reconstruction(
                self.case,
                self.digest,
                input_schema=schema,
                budgets=ReconstructionBudgets(probe_limits=limits),
            )

    def test_schema_reader_rejects_links_directories_and_special_files(self) -> None:
        schema = self.root / "input-schema.json"
        schema.write_bytes(SCHEMA_BYTES)
        self.assertEqual(read_reconstruction_schema(schema), self.schema)

        link = self.root / "schema-link.json"
        link.symlink_to(schema)
        with self.assertRaisesRegex(ValueError, "regular non-link"):
            read_reconstruction_schema(link)
        with self.assertRaisesRegex(ValueError, "regular non-link"):
            read_reconstruction_schema(self.root)

        fifo = self.root / "schema.fifo"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(ValueError, "regular non-link"):
            read_reconstruction_schema(fifo)

        with mock.patch(
            "resurgam.intelligence.reconstruction.os.read",
            side_effect=OSError("injected read failure"),
        ):
            with self.assertRaisesRegex(ValueError, "cannot read reconstruction schema"):
                read_reconstruction_schema(schema)

    def test_records_reject_unknown_fields_versions_and_nested_digest_drift(self) -> None:
        record = self.plan().to_dict()
        record["unexpected"] = True
        with self.assertRaisesRegex(ValueError, "unexpected"):
            CaseReconstructionPlan.from_dict(record)

        record = self.plan().to_dict()
        record["schema_version"] = "resurgam.case-reconstruction-plan.v999"
        with self.assertRaisesRegex(ValueError, "unsupported schema_version"):
            CaseReconstructionPlan.from_dict(record)

        record = self.plan().to_dict()
        record["request"]["budgets_digest"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "budgets_digest"):
            CaseReconstructionPlan.from_dict(record)

    def test_records_derive_claim_text_and_reject_boolean_schema_version(self) -> None:
        plan = self.plan()
        eligibility = plan.eligibility.to_dict()
        eligibility["reason"] = "verified despite no execution"
        with self.assertRaisesRegex(ValueError, "reason does not match"):
            ReconstructionEligibility.from_dict(eligibility)

        record = plan.to_dict()
        record["reason"] = "different claim"
        with self.assertRaisesRegex(ValueError, "plan reason"):
            CaseReconstructionPlan.from_dict(record)

        case_input = plan.request.case.to_dict()
        case_input["case_schema_version"] = True
        with self.assertRaisesRegex(ValueError, "case_schema_version"):
            ReconstructionCaseInput.from_dict(case_input)

        with self.assertRaisesRegex(ValueError, "invalid character"):
            ReconstructionRunnerPolicy(image="reviewed/image:1\nINJECTED")

    def test_existing_cas_enforces_size_privacy_and_final_revalidation(self) -> None:
        store_root = self.case.root / "artifacts"
        with self.assertRaisesRegex(ValueError, "configured byte limit"):
            ArtifactStore.open_existing(
                store_root,
                max_artifact_bytes=len(_eligible_elf()) - 1,
            ).resolve(self.digest, expected_size=len(_eligible_elf()))

        with mock.patch(
            "resurgam.intelligence.artifacts._hash_regular_file",
            side_effect=AssertionError("oversized object was hashed"),
        ):
            with self.assertRaisesRegex(ValueError, "configured byte limit"):
                ArtifactStore.open_existing(
                    store_root,
                    max_artifact_bytes=len(_eligible_elf()) - 1,
                ).resolve(self.digest, expected_size=len(_eligible_elf()))

        store_root.chmod(0o755)
        try:
            with self.assertRaisesRegex(ValueError, "private mode 0700"):
                ArtifactStore.open_existing(store_root)
        finally:
            store_root.chmod(0o700)

        stored = store_root / "sha256" / self.digest[:2] / self.digest
        original_resolve = ArtifactStore.resolve
        calls = 0

        def racing_resolve(
            store: ArtifactStore,
            digest: str,
            *,
            expected_size: int | None = None,
        ) -> Path:
            nonlocal calls
            calls += 1
            if calls == 2:
                stored.chmod(0o600)
                stored.write_bytes(b"X" * len(_eligible_elf()))
                stored.chmod(0o400)
            return original_resolve(store, digest, expected_size=expected_size)

        with mock.patch.object(ArtifactStore, "resolve", new=racing_resolve):
            with self.assertRaisesRegex(ValueError, "changed while it was being assessed"):
                self.plan()

    def test_open_existing_never_creates_missing_store(self) -> None:
        missing = self.root / "does-not-exist"
        with self.assertRaisesRegex(ValueError, "cannot inspect"):
            ArtifactStore.open_existing(missing)
        self.assertFalse(missing.exists())

        link = self.root / "store-link"
        link.symlink_to(self.case.root / "artifacts", target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "real directory"):
            ArtifactStore.open_existing(link)

    def test_descriptor_io_errors_are_translated(self) -> None:
        with mock.patch(
            "resurgam.intelligence.reconstruction._inspect_supported_elf_descriptor",
            side_effect=OSError("injected pread failure"),
        ):
            with self.assertRaisesRegex(
                ValueError,
                "cannot read verified case artifact bytes",
            ):
                self.plan()


def _with_elf_field(value: bytes, offset: int, replacement: bytes) -> bytes:
    output = bytearray(value)
    output[offset : offset + len(replacement)] = replacement
    return bytes(output)


def _eligible_elf() -> bytes:
    size = 64 + 56 + 1
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8),
        2,
        62,
        1,
        0x400078,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    program = struct.pack(
        "<IIQQQQQQ",
        1,
        5,
        0,
        0x400000,
        0x400000,
        size,
        size,
        0x1000,
    )
    return header + program + b"\xc3"


def _eligible_pie(*, duplicate_interpreter: bool = False) -> bytes:
    interpreter = b"/lib64/ld-linux-x86-64.so.2\x00"
    program_count = 3 if duplicate_interpreter else 2
    interpreter_offset = 64 + (program_count * 56)
    code_offset = interpreter_offset + len(interpreter)
    size = code_offset + 1
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8),
        3,
        62,
        1,
        0x400000 + code_offset,
        64,
        0,
        0,
        64,
        56,
        program_count,
        0,
        0,
        0,
    )
    load = struct.pack(
        "<IIQQQQQQ",
        1,
        5,
        0,
        0x400000,
        0x400000,
        size,
        size,
        0x1000,
    )
    interp = struct.pack(
        "<IIQQQQQQ",
        3,
        4,
        interpreter_offset,
        0,
        0,
        len(interpreter),
        len(interpreter),
        1,
    )
    programs = load + interp + (interp if duplicate_interpreter else b"")
    return header + programs + interpreter + b"\xc3"


def _tree_snapshot(root: Path) -> tuple[tuple[str, int, int, str | None], ...]:
    records: list[tuple[str, int, int, str | None]] = []
    for path in sorted(root.rglob("*")):
        status = path.lstat()
        digest = (
            hashlib.sha256(path.read_bytes()).hexdigest()
            if stat.S_ISREG(status.st_mode)
            else None
        )
        records.append(
            (
                path.relative_to(root).as_posix(),
                stat.S_IMODE(status.st_mode),
                status.st_size,
                digest,
            )
        )
    return tuple(records)


if __name__ == "__main__":
    unittest.main()
