from __future__ import annotations

import hashlib
import io
import math
import stat
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import resurgam.intelligence.recursive_decomposition as recursive_module
from resurgam._json import canonical_json
from resurgam.intelligence.analyzers import (
    ARTIFACT_DECOMPOSE,
    AnalyzerMetadata,
    AnalyzerRegistry,
    RegisteredAnalyzer,
)
from resurgam.intelligence.artifacts import Artifact, ArtifactStore
from resurgam.intelligence.decomposition import (
    DecomposedChild,
    DecompositionLimits,
    DecompositionResult,
)
from resurgam.intelligence.recursive_decomposition import (
    RECURSIVE_EXPANSION_RATIO_LIMIT,
    decompose_artifact_tree,
)


_ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
_ELF_X86_64 = b"\x7fELF" + bytes((2, 1)) + bytes(12) + b"\x3e\x00"


def zip_bytes(
    entries: list[tuple[str, bytes]],
    *,
    compression: int = zipfile.ZIP_STORED,
) -> bytes:
    """Build deterministic ZIP bytes without consulting the host clock."""

    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, payload in entries:
            member = zipfile.ZipInfo(name, date_time=_ZIP_TIMESTAMP)
            member.compress_type = compression
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(member, payload)
    return output.getvalue()


def tar_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    """Build deterministic regular-file TAR bytes."""

    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, payload in entries:
            member = tarfile.TarInfo(name)
            member.mode = 0o644
            member.size = len(payload)
            member.mtime = 0
            archive.addfile(member, io.BytesIO(payload))
    return output.getvalue()


def apk_bytes(*, native: bytes = _ELF_X86_64) -> bytes:
    """Return APK-shaped ZIP bytes; derived copies stay shallow-identified."""

    return zip_bytes(
        [
            ("AndroidManifest.xml", b"manifest"),
            ("classes.dex", b"dex\n039\x00"),
            ("lib/x86_64/libfixture.so", native),
        ]
    )


class RecursiveDecompositionTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = ArtifactStore(self.root / "artifacts")

    def ingest_bytes(self, name: str, payload: bytes) -> Artifact:
        source = self.root / name
        source.write_bytes(payload)
        return self.store.ingest(source)

    def nested_fixture(self) -> tuple[Artifact, dict[str, str]]:
        apk = apk_bytes()
        bundle = tar_bytes([("apps/example.apk", apk)])
        outer = zip_bytes([("layers/bundle.tar", bundle)])
        artifact = self.ingest_bytes("root.zip", outer)
        return artifact, {
            "root": artifact.sha256,
            "tar": hashlib.sha256(bundle).hexdigest(),
            "apk": hashlib.sha256(apk).hexdigest(),
            "manifest": hashlib.sha256(b"manifest").hexdigest(),
            "dex": hashlib.sha256(b"dex\n039\x00").hexdigest(),
            "elf": hashlib.sha256(_ELF_X86_64).hexdigest(),
        }

    def test_nested_zip_tar_apk_is_breadth_first_and_deterministic(self) -> None:
        artifact, digests = self.nested_fixture()
        limits = DecompositionLimits(max_depth=3)

        with (
            mock.patch(
                "resurgam.static.analyse.StaticAnalyzer.analyse",
                side_effect=AssertionError("static analysis must not execute"),
            ) as static_analyse,
            mock.patch(
                "resurgam.static.ghidra.GhidraHeadlessBackend.analyse",
                side_effect=AssertionError("Ghidra must not execute"),
            ) as ghidra_analyse,
        ):
            first = decompose_artifact_tree(
                artifact,
                self.store,
                limits=limits,
            )
            second = decompose_artifact_tree(
                artifact,
                self.store,
                limits=limits,
            )

        self.assertEqual(first.status, "complete")
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(
            canonical_json(first.to_dict()),
            canonical_json(second.to_dict()),
        )
        self.assertEqual(
            [node.artifact.sha256 for node in first.nodes],
            [
                digests["root"],
                digests["tar"],
                digests["apk"],
                digests["manifest"],
                digests["dex"],
                digests["elf"],
            ],
        )
        self.assertEqual([node.sequence for node in first.nodes], list(range(6)))
        self.assertEqual([node.depth for node in first.nodes], [0, 1, 2, 3, 3, 3])
        self.assertEqual(
            [node.parent_sequence for node in first.nodes],
            [None, 0, 1, 2, 2, 2],
        )
        self.assertEqual(
            [node.disposition for node in first.nodes],
            ["decomposed", "decomposed", "decomposed", "leaf", "leaf", "leaf"],
        )
        self.assertEqual(first.to_dict()["counts"]["layers_executed"], 3)
        self.assertEqual(
            [item.member_path for item in first.occurrences],
            [
                "layers/bundle.tar",
                "apps/example.apk",
                "AndroidManifest.xml",
                "classes.dex",
                "lib/x86_64/libfixture.so",
            ],
        )
        for node in first.nodes[:3]:
            self.assertEqual(node.plan.status, "ready")  # type: ignore[union-attr]
            self.assertEqual(
                node.plan.selected_analyzer,  # type: ignore[union-attr]
                "resurgam.decompose",
            )
        self.assertFalse(static_analyse.called)
        self.assertFalse(ghidra_analyse.called)

        receipt_text = canonical_json(first.to_dict())
        self.assertNotIn(str(self.root), receipt_text)
        self.assertNotIn("stored_path", receipt_text)
        self.assertNotIn("source_name", receipt_text)
        self.assertNotIn("object_created", receipt_text)

    def test_depth_limit_records_archive_without_opening_it(self) -> None:
        artifact, digests = self.nested_fixture()

        result = decompose_artifact_tree(
            artifact,
            self.store,
            limits=DecompositionLimits(max_depth=2),
        )

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.stop_reason, "depth-limit")
        self.assertEqual(
            [node.artifact.sha256 for node in result.nodes],
            [
                digests["root"],
                digests["tar"],
                digests["apk"],
            ],
        )
        self.assertEqual(
            [node.disposition for node in result.nodes],
            ["decomposed", "decomposed", "depth-limited"],
        )
        self.assertEqual(result.to_dict()["counts"]["layers_executed"], 2)
        self.assertEqual(result.to_dict()["counts"]["depth_limited"], 1)
        self.assertEqual([item.depth for item in result.occurrences], [1, 2])

    def test_entry_budget_is_shared_across_archive_layers(self) -> None:
        inner = zip_bytes([("first.txt", b"one"), ("second.txt", b"two")])
        artifact = self.ingest_bytes(
            "entry-budget.zip",
            zip_bytes([("inner.zip", inner)]),
        )

        result = decompose_artifact_tree(
            artifact,
            self.store,
            limits=DecompositionLimits(max_depth=2, max_entries=2),
        )

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.entries_consumed, 2)
        self.assertEqual(result.stop_reason, "entry-limit")
        self.assertEqual(
            [item.member_path for item in result.occurrences],
            ["inner.zip", "first.txt"],
        )
        self.assertEqual(result.nodes[1].layer.status, "partial")  # type: ignore[union-attr]
        self.assertEqual(result.nodes[1].layer.stop_reason, "entry-limit")  # type: ignore[union-attr]

    def test_expanded_byte_budget_is_shared_across_archive_layers(self) -> None:
        inner = zip_bytes([("payload.bin", b"1234")])
        artifact = self.ingest_bytes(
            "byte-budget.zip",
            zip_bytes([("inner.zip", inner)]),
        )
        limit = len(inner) + 3

        result = decompose_artifact_tree(
            artifact,
            self.store,
            limits=DecompositionLimits(
                max_depth=2,
                max_total_bytes=limit,
                max_expansion_ratio=1_000.0,
            ),
        )

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.max_expanded_bytes, limit)
        self.assertEqual(result.expanded_bytes_consumed, len(inner))
        self.assertEqual(result.stop_reason, "total-expanded-byte-limit")
        self.assertEqual(
            [item.member_path for item in result.occurrences],
            ["inner.zip"],
        )
        self.assertEqual(result.nodes[1].layer.status, "partial")  # type: ignore[union-attr]
        self.assertEqual(
            result.nodes[1].layer.stop_reason,  # type: ignore[union-attr]
            "total-expanded-byte-limit",
        )

    def test_root_expansion_ratio_is_shared_across_archive_layers(self) -> None:
        inner = zip_bytes([("payload.bin", b"A" * 4096)])
        artifact = self.ingest_bytes(
            "ratio-budget.zip",
            zip_bytes([("inner.zip", inner)]),
        )
        limits = DecompositionLimits(
            max_depth=2,
            max_total_bytes=1024 * 1024,
            max_expansion_ratio=1.2,
        )

        result = decompose_artifact_tree(
            artifact,
            self.store,
            limits=limits,
        )

        expected_limit = math.floor(artifact.size * limits.max_expansion_ratio)
        self.assertEqual(result.status, "partial")
        self.assertEqual(result.max_expanded_bytes, expected_limit)
        self.assertEqual(result.expanded_stop_reason, RECURSIVE_EXPANSION_RATIO_LIMIT)
        self.assertEqual(result.expanded_bytes_consumed, len(inner))
        self.assertEqual(result.stop_reason, RECURSIVE_EXPANSION_RATIO_LIMIT)
        self.assertEqual(
            [item.member_path for item in result.occurrences],
            ["inner.zip"],
        )

    def test_duplicate_archive_bytes_are_processed_once_with_two_occurrences(
        self,
    ) -> None:
        inner = zip_bytes([("leaf.txt", b"same")])
        inner_digest = hashlib.sha256(inner).hexdigest()
        artifact = self.ingest_bytes(
            "duplicates.zip",
            zip_bytes([("first.zip", inner), ("second.zip", inner)]),
        )

        result = decompose_artifact_tree(
            artifact,
            self.store,
            limits=DecompositionLimits(max_depth=2),
        )

        self.assertEqual(result.status, "complete")
        matching_nodes = [
            node for node in result.nodes if node.artifact.sha256 == inner_digest
        ]
        self.assertEqual(len(matching_nodes), 1)
        self.assertEqual(result.to_dict()["counts"]["layers_executed"], 2)
        self.assertEqual(result.to_dict()["counts"]["duplicate_occurrences"], 1)
        duplicate_sources = result.occurrences[:2]
        self.assertEqual(
            [item.member_path for item in duplicate_sources],
            ["first.zip", "second.zip"],
        )
        self.assertEqual(
            [item.disposition for item in duplicate_sources],
            ["discovered", "duplicate"],
        )
        self.assertEqual(
            {item.child_sequence for item in duplicate_sources},
            {matching_nodes[0].sequence},
        )

    def test_router_rejects_unreviewed_decomposer_and_leaves_are_not_executed(
        self,
    ) -> None:
        fake_registry = AnalyzerRegistry(
            (
                RegisteredAnalyzer(
                    AnalyzerMetadata(
                        name="fixture.decompose",
                        version="1",
                        accepted_formats=("zip",),
                        capabilities=(ARTIFACT_DECOMPOSE,),
                        execution_kind="in-process",
                        network_required=False,
                        priority=0,
                        description="An unreviewed test decomposer.",
                    )
                ),
            )
        )
        archive = self.ingest_bytes(
            "unreviewed.zip",
            zip_bytes([("native", _ELF_X86_64)]),
        )

        with mock.patch(
            "resurgam.intelligence.recursive_decomposition.decompose_artifact"
        ) as decomposer:
            rejected = decompose_artifact_tree(
                archive,
                self.store,
                registry=fake_registry,
            )

        self.assertEqual(rejected.status, "failed")
        self.assertEqual(
            rejected.nodes[0].reason,
            "router-selected-unreviewed-decomposer",
        )
        self.assertFalse(decomposer.called)

        plain = self.ingest_bytes("plain.bin", b"not an archive")
        with mock.patch(
            "resurgam.intelligence.recursive_decomposition.decompose_artifact"
        ) as decomposer:
            unavailable = decompose_artifact_tree(plain, self.store)
        self.assertEqual(unavailable.status, "unavailable")
        self.assertEqual(unavailable.nodes[0].disposition, "leaf")
        self.assertIsNone(unavailable.nodes[0].layer)
        self.assertFalse(decomposer.called)

    def test_one_absolute_deadline_is_not_reset_for_nested_layers(self) -> None:
        inner = zip_bytes([("leaf.txt", b"safe")])
        artifact = self.ingest_bytes(
            "deadline.zip",
            zip_bytes([("inner.zip", inner)]),
        )

        class Clock:
            value = 0.0

            def __call__(self) -> float:
                return self.value

        clock = Clock()
        original = recursive_module.decompose_artifact
        calls = 0

        def advance_after_first_layer(*args: object, **kwargs: object) -> object:
            nonlocal calls
            result = original(*args, **kwargs)  # type: ignore[arg-type]
            calls += 1
            if calls == 1:
                clock.value = 2.0
            return result

        with mock.patch.object(
            recursive_module,
            "decompose_artifact",
            side_effect=advance_after_first_layer,
        ):
            result = decompose_artifact_tree(
                artifact,
                self.store,
                limits=DecompositionLimits(max_depth=2, timeout_seconds=1.0),
                monotonic=clock,
            )

        self.assertEqual(calls, 1)
        self.assertEqual(result.status, "partial")
        self.assertEqual(result.stop_reason, "timeout")
        self.assertEqual(
            [node.disposition for node in result.nodes],
            ["decomposed", "budget-limited"],
        )

    def test_digest_ancestry_cycle_is_recorded_without_requeue(self) -> None:
        artifact = self.ingest_bytes(
            "cycle.zip",
            zip_bytes([("placeholder", b"safe")]),
        )
        cycle_layer = DecompositionResult(
            schema_version="resurgam.decomposition.v1",
            root_sha256=artifact.sha256,
            analyzer="archive.structure",
            analyzer_version="1",
            archive_kind="zip",
            status="complete",
            limits=DecompositionLimits(),
            entries_seen=1,
            regular_entries_seen=1,
            total_emitted_bytes=artifact.size,
            children=(
                DecomposedChild(
                    ordinal=0,
                    member_path="self.zip",
                    depth=1,
                    declared_size=artifact.size,
                    compressed_size=artifact.size,
                    artifact=artifact,
                ),
            ),
        )

        with mock.patch.object(
            recursive_module,
            "decompose_artifact",
            return_value=cycle_layer,
        ) as decomposer:
            result = decompose_artifact_tree(artifact, self.store)

        self.assertEqual(decomposer.call_count, 1)
        self.assertEqual(result.status, "partial")
        self.assertEqual(len(result.nodes), 1)
        self.assertEqual(len(result.occurrences), 1)
        self.assertEqual(result.occurrences[0].disposition, "cycle")
        self.assertEqual(result.occurrences[0].child_sequence, 0)
        self.assertEqual(result.stop_reason, "digest-cycle")


if __name__ == "__main__":
    unittest.main()
