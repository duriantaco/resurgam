from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from resurgam._json import stable_digest
from resurgam.intelligence.artifact_indicators import (
    ARTIFACT_INDICATOR_SCHEMA,
    ARTIFACT_INDICATORS_SCHEMA,
    ArtifactIndicator,
    ArtifactIndicatorError,
    ArtifactIndicatorLimits,
    ArtifactIndicatorResult,
    extract_artifact_indicators,
)
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.model import Entity, Relationship

ARTIFACT_SHA256 = "a" * 64
OTHER_SHA256 = "b" * 64


def _artifact() -> Entity:
    return Entity(
        "artifact",
        f"sha256:{ARTIFACT_SHA256}",
        "fixture",
        {"sha256": ARTIFACT_SHA256},
    )


def _analysis(*domains: object, sha256: str = ARTIFACT_SHA256) -> Entity:
    return Entity(
        "analysis",
        "urn:resurgam:analysis:"
        + stable_digest({"domains": list(domains), "sha256": sha256}),
        "mobile analysis",
        {
            "artifact_sha256": sha256,
            "mobile": {
                "selected": True,
                "schema_version": "resurgam.mobile-summary.v1",
                "platform": "ios",
                "application": {
                    "ats": {"exception_domains": list(domains)},
                },
            },
        },
    )


def _unsupported_analysis(*, sha256: str = ARTIFACT_SHA256) -> Entity:
    return Entity(
        "analysis",
        "urn:resurgam:analysis:"
        + stable_digest({"platform": "android", "sha256": sha256}),
        "unsupported mobile analysis",
        {
            "artifact_sha256": sha256,
            "mobile": {
                "selected": True,
                "schema_version": "resurgam.mobile-summary.v1",
                "platform": "android",
            },
        },
    )


def _native_string(
    coordinate: str,
    records: tuple[dict[str, object], ...],
    *,
    sha256: str = ARTIFACT_SHA256,
) -> Entity:
    return Entity(
        "native-string",
        "urn:resurgam:native-string:"
        + stable_digest(
            {"coordinate": coordinate, "records": records, "sha256": sha256}
        ),
        coordinate,
        {
            "artifact_sha256": sha256,
            "coordinate": coordinate,
            "names": [coordinate],
            "records": records,
            "provenance": [],
        },
    )


def _static(value: str, *, truncated: bool = False) -> dict[str, object]:
    return {
        "source": "static",
        "value": value,
        "total_length": len(value),
        "sha256": stable_digest(value),
        "truncated": truncated,
        "offset": 12,
    }


def _ghidra(value: str) -> dict[str, object]:
    return {
        "source": "ghidra",
        "address": "ram:0x1000",
        "value": value,
        "length": len(value),
        "data_type": "string",
    }


def _graph(
    artifact: Entity,
    *sources: tuple[str, Entity],
) -> dict[str, object]:
    relationships = [
        Relationship(artifact.id, predicate, source.id).to_dict()
        for predicate, source in sources
    ]
    return {
        "entities": [artifact.to_dict(), *(source.to_dict() for _, source in sources)],
        "relationships": relationships,
        "observations": [],
        "findings": [],
    }


class ArtifactIndicatorExtractionTests(unittest.TestCase):
    def test_extracts_only_canonical_public_candidates_with_source_context(
        self,
    ) -> None:
        artifact = _artifact()
        analysis = _analysis(
            "API.Example.DEV.",
            "localhost",
            "10.0.0.1",
            "service.internal",
        )
        static = _native_string("file-offset:12", (_static("cdn.example.dev"),))
        ghidra = _native_string(
            "virtual-address:ram:0x1000",
            (
                _ghidra(
                    "endpoint=https://API.Example.DEV:443/v1#ignored); "
                    "resolver=https://[2001:4860:4860::8888]/dns-query"
                ),
            ),
        )
        sources = (
            ("analysed-by", analysis),
            ("contains-native-string", static),
            ("contains-native-string", ghidra),
        )
        with TemporaryDirectory() as directory:
            with CaseStore.create(Path(directory), "indicator fixture") as case:
                case.add_entity(artifact)
                for predicate, source in sources:
                    case.add_entity(source)
                    case.add_relationship(
                        Relationship(artifact.id, predicate, source.id)
                    )
                graph = case.export_graph()

        result = extract_artifact_indicators(graph, artifact.id)

        self.assertEqual(result.schema_version, ARTIFACT_INDICATORS_SCHEMA)
        self.assertNotEqual(ARTIFACT_INDICATOR_SCHEMA, ARTIFACT_INDICATORS_SCHEMA)
        self.assertTrue(
            all(
                item.schema_version == ARTIFACT_INDICATOR_SCHEMA
                for item in result.candidates
            )
        )
        self.assertEqual(result.digest, stable_digest(result.to_dict()))
        self.assertEqual(
            {(item.kind, item.key) for item in result.candidates},
            {
                ("domain", "api.example.dev"),
                ("domain", "cdn.example.dev"),
                ("url", "https://api.example.dev/v1"),
            },
        )
        mobile = next(
            item
            for item in result.candidates
            if item.source_type == "mobile-ats-exception-domain"
        )
        self.assertEqual(mobile.source_entity_id, analysis.id)
        self.assertEqual(
            mobile.source_location,
            "mobile.application.ats.exception_domains",
        )
        self.assertTrue(all(item.status == "candidate" for item in result.candidates))
        self.assertFalse(result.truncated)
        decoded = ArtifactIndicatorResult.from_dict(result.to_dict())
        self.assertEqual(decoded, result)
        self.assertEqual(decoded.digest, result.digest)
        self.assertEqual(
            ArtifactIndicator.from_dict(result.candidates[0].to_dict()),
            result.candidates[0],
        )

        tampered = result.candidates[0].to_dict()
        tampered["id"] = "lead_" + "0" * 64
        with self.assertRaisesRegex(ValueError, "id does not match"):
            ArtifactIndicator.from_dict(tampered)

        wrong_schema = result.candidates[0].to_dict()
        wrong_schema["schema_version"] = ARTIFACT_INDICATORS_SCHEMA
        with self.assertRaisesRegex(ValueError, "unsupported schema_version"):
            ArtifactIndicator.from_dict(wrong_schema)

        extended_result = result.to_dict()
        extended_result["unexpected"] = True
        with self.assertRaisesRegex(ValueError, "invalid fields"):
            ArtifactIndicatorResult.from_dict(extended_result)

    def test_rejects_rfc_reserved_example_suffix(self) -> None:
        artifact = _artifact()
        analysis = _analysis("host.example")
        native = _native_string("file-offset:4", (_static("host.example"),))
        graph = _graph(
            artifact,
            ("analysed-by", analysis),
            ("contains-native-string", native),
        )

        result = extract_artifact_indicators(graph, artifact.id)

        self.assertEqual(result.candidates, ())
        self.assertEqual(result.counts["values_rejected"], 2)

    def test_result_constructor_enforces_serialized_invariants(self) -> None:
        artifact = _artifact()
        native = _native_string(
            "file-offset:12",
            (_static("https://api.example.dev https://cdn.example.dev"),),
        )
        result = extract_artifact_indicators(
            _graph(artifact, ("contains-native-string", native)),
            artifact.id,
        )

        for mutate in (
            lambda counts: counts.pop("values_examined"),
            lambda counts: counts.__setitem__("unexpected", 0),
        ):
            with self.subTest(mutate=mutate):
                counts = dict(result.counts)
                mutate(counts)
                with self.assertRaisesRegex(ValueError, "counts has invalid fields"):
                    ArtifactIndicatorResult(
                        artifact_entity_id=artifact.id,
                        candidates=result.candidates,
                        counts=counts,
                        truncated=result.truncated,
                        limits=result.limits,
                    )

        mismatched_counts = dict(result.counts)
        mismatched_counts["candidates_emitted"] = 0
        with self.assertRaisesRegex(
            ValueError,
            "candidates_emitted does not match candidates",
        ):
            ArtifactIndicatorResult(
                artifact_entity_id=artifact.id,
                candidates=result.candidates,
                counts=mismatched_counts,
                truncated=result.truncated,
                limits=result.limits,
            )

        with self.assertRaisesRegex(
            ValueError,
            "candidates exceeds the declared result limit",
        ):
            ArtifactIndicatorResult(
                artifact_entity_id=artifact.id,
                candidates=result.candidates,
                counts=result.counts,
                truncated=result.truncated,
                limits=ArtifactIndicatorLimits(max_candidates=1),
            )

    def test_rejects_falsy_non_limit_objects(self) -> None:
        artifact = _artifact()
        graph = _graph(artifact)

        for invalid in (False, 0, {}, ()):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(
                    TypeError,
                    "limits must be ArtifactIndicatorLimits",
                ):
                    extract_artifact_indicators(
                        graph,
                        artifact.id,
                        limits=invalid,  # type: ignore[arg-type]
                    )

    def test_requires_a_direct_artifact_link_and_matching_digest(self) -> None:
        artifact = _artifact()
        unlinked = _native_string("file-offset:1", (_static("unlinked.example.dev"),))
        wrong_digest = _native_string(
            "file-offset:2",
            (_static("wrong.example.dev"),),
            sha256=OTHER_SHA256,
        )
        graph = {
            "entities": [
                artifact.to_dict(),
                unlinked.to_dict(),
                wrong_digest.to_dict(),
            ],
            "relationships": [
                Relationship(
                    artifact.id,
                    "contains-native-string",
                    wrong_digest.id,
                ).to_dict()
            ],
        }

        result = extract_artifact_indicators(graph, artifact.id)

        self.assertEqual(result.candidates, ())
        self.assertEqual(result.counts["linked_sources"], 1)
        self.assertEqual(result.counts["sources_rejected"], 1)

    def test_counts_linked_but_unsupported_analysis_as_rejected(self) -> None:
        artifact = _artifact()
        unsupported = _unsupported_analysis()

        result = extract_artifact_indicators(
            _graph(artifact, ("analysed-by", unsupported)),
            artifact.id,
        )

        self.assertEqual(result.candidates, ())
        self.assertEqual(result.counts["sources_examined"], 1)
        self.assertEqual(result.counts["sources_rejected"], 1)
        self.assertEqual(result.counts["mobile_analysis_sources"], 0)

    def test_rejects_truncated_private_local_and_credential_values(self) -> None:
        artifact = _artifact()
        truncated = _native_string(
            "file-offset:10",
            (_static("https://public.example.dev/path", truncated=True),),
        )
        unsafe = _native_string(
            "virtual-address:ram:0x2000",
            (
                _ghidra(
                    "https://user:secret@example.dev "
                    "http://127.0.0.1:8080/private service.local"
                ),
            ),
        )
        graph = _graph(
            artifact,
            ("contains-native-string", truncated),
            ("contains-native-string", unsafe),
        )

        result = extract_artifact_indicators(graph, artifact.id)

        self.assertEqual(result.candidates, ())
        self.assertGreaterEqual(result.counts["values_rejected"], 3)

    def test_top_level_order_does_not_change_bounded_output(self) -> None:
        artifact = _artifact()
        sources = tuple(
            (
                "contains-native-string",
                _native_string(
                    f"file-offset:{index}",
                    (_static(f"host-{index}.example.dev"),),
                ),
            )
            for index in range(3)
        )
        graph = _graph(artifact, *sources)
        reversed_graph = {
            "entities": list(reversed(graph["entities"])),
            "relationships": list(reversed(graph["relationships"])),
        }
        limits = ArtifactIndicatorLimits(
            max_candidate_occurrences=2,
            max_candidates=2,
        )

        first = extract_artifact_indicators(graph, artifact.id, limits=limits)
        second = extract_artifact_indicators(
            reversed_graph,
            artifact.id,
            limits=limits,
        )

        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(len(first.candidates), 2)
        self.assertTrue(first.truncated)
        self.assertEqual(first.counts["candidate_occurrences"], 2)
        self.assertEqual(first.counts["candidates_omitted"], 1)

    def test_graph_collection_limits_are_enforced_before_projection(self) -> None:
        artifact = _artifact()
        source = _native_string("file-offset:1", (_static("api.example.dev"),))
        graph = _graph(artifact, ("contains-native-string", source))

        with self.assertRaisesRegex(ArtifactIndicatorError, "entities exceeds limit"):
            extract_artifact_indicators(
                graph,
                artifact.id,
                limits=ArtifactIndicatorLimits(max_entities=1),
            )


if __name__ == "__main__":
    unittest.main()
