from __future__ import annotations

import json
import re
import unittest
from typing import Any

from resurgam._json import canonical_json
from resurgam.intelligence.ecosystem_graph import package_version_entity
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.package_identity import canonical_package_entity
from resurgam.intelligence.sbom import (
    CYCLONEDX_SPEC_VERSION,
    SbomExportLimits,
    SbomImportLimits,
    _deterministic_urn_uuid,
    build_cyclonedx_document,
    parse_cyclonedx_document,
    parse_package_url,
)

TOOL_VERSION = "9.9.9"
ARTIFACT_SHA256 = "a" * 64
DERIVED_SOURCE = f"urn:resurgam:artifact:{ARTIFACT_SHA256}"
SUPPLIED_SOURCE = "urn:resurgam:sbom:" + "c" * 64
URN_UUID = re.compile(
    r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z"
)


def _observations() -> tuple[Observation, Observation]:
    derived = Observation(
        collector="ecosystem.manifests",
        version="1",
        mode="derived",
        source_uri=DERIVED_SOURCE,
        retrieved_at="2026-07-31T12:30:00Z",
        raw_sha256="b" * 64,
    )
    supplied = Observation(
        collector="sbom.supplied",
        version="1",
        mode="supplied",
        source_uri=SUPPLIED_SOURCE,
        retrieved_at="2026-07-31T12:35:00Z",
        raw_sha256="c" * 64,
    )
    return derived, supplied


def _graph(
    *, dependency_name: str = "urllib3", version: str = "2.0.7"
) -> dict[str, Any]:
    artifact = Entity(
        kind="artifact",
        key=f"sha256:{ARTIFACT_SHA256}",
        label=f"artifact {ARTIFACT_SHA256[:12]}",
        properties={"sha256": ARTIFACT_SHA256, "size": 4096},
    )
    manifest = Entity(
        kind="package-manifest",
        key="urn:resurgam:package-manifest:manifest-1",
        label="pyproject.toml",
        properties={"manifest_kind": "pyproject"},
    )
    root_package = canonical_package_entity("PyPI", "demo")
    dependency = canonical_package_entity("PyPI", dependency_name)
    dependency_version = package_version_entity(dependency, version)
    derived, supplied = _observations()
    entities = (artifact, manifest, root_package, dependency, dependency_version)
    relationships = (
        Relationship(artifact.id, "has-manifest", manifest.id, {}),
        Relationship(manifest.id, "declares-package", root_package.id, {}),
        Relationship(manifest.id, "declares-dependency", dependency.id, {}),
        Relationship(root_package.id, "depends-on", dependency.id, {}),
        Relationship(
            dependency.id,
            "has-version",
            dependency_version.id,
            {"version": version},
        ),
    )
    links = [
        {"entity_id": artifact.id, "evidence_id": derived.id},
        {"entity_id": root_package.id, "evidence_id": derived.id},
        {"entity_id": dependency.id, "evidence_id": derived.id},
        {"entity_id": dependency_version.id, "evidence_id": derived.id},
        {"entity_id": dependency_version.id, "evidence_id": supplied.id},
    ]
    return {
        "schema": {"name": "resurgam.intelligence.case", "version": 1},
        "case": {"slug": "sbom-fixture"},
        "entities": [
            entity.to_dict() for entity in sorted(entities, key=lambda item: item.id)
        ],
        "relationships": [
            record.to_dict()
            for record in sorted(relationships, key=lambda item: item.id)
        ],
        "observations": [
            record.to_dict()
            for record in sorted((derived, supplied), key=lambda item: item.id)
        ],
        "findings": [],
        "evidence_links": {
            "entities": sorted(
                links,
                key=lambda item: (item["entity_id"], item["evidence_id"]),
            ),
            "relationships": [],
        },
    }


def _coverage(graph: dict[str, Any]) -> list[dict[str, Any]]:
    version_entity = next(
        record for record in graph["entities"] if record["kind"] == "package-version"
    )
    evidence_id = graph["observations"][0]["id"]
    record = Coverage(
        subject_id=Subject(version_entity["kind"], version_entity["key"]).id,
        capability="package.manifest-inventory",
        status="partial",
        started_at="2026-07-31T12:29:00Z",
        finished_at="2026-07-31T12:30:00Z",
        evidence_ids=(evidence_id,),
        scope={"manifest": "pyproject.toml"},
        gaps=(
            "Transitive dependency resolution was not performed.",
            "No artifact was inspected to confirm installation.",
        ),
        details="One declared manifest was inventoried.",
    )
    return [record.to_dict()]


def _artifact_id(graph: dict[str, Any]) -> str:
    return next(
        str(record["id"])
        for record in graph["entities"]
        if record["kind"] == "artifact"
    )


def _cyclonedx(components: list[Any], dependencies: list[Any] | None = None) -> bytes:
    document: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": components,
    }
    if dependencies is not None:
        document["dependencies"] = dependencies
    return json.dumps(document, sort_keys=True).encode("utf-8")


class SbomExportTests(unittest.TestCase):
    def export(self, **kwargs: Any) -> Any:
        graph = kwargs.pop("graph", None) or _graph()
        coverage = kwargs.pop("coverage", None)
        if coverage is None:
            coverage = _coverage(graph)
        return build_cyclonedx_document(
            graph,
            coverage,
            tool_version=TOOL_VERSION,
            **kwargs,
        )

    def test_export_is_byte_identical_across_runs(self) -> None:
        first = self.export(graph=_graph(), root_entity_id=_artifact_id(_graph()))
        second = self.export(graph=_graph(), root_entity_id=_artifact_id(_graph()))

        self.assertEqual(
            canonical_json(first.document),
            canonical_json(second.document),
        )
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(first.document["bomFormat"], "CycloneDX")
        self.assertEqual(first.document["specVersion"], CYCLONEDX_SPEC_VERSION)
        self.assertEqual(first.document["version"], 1)
        self.assertEqual(first.component_count, 3)
        self.assertEqual(
            first.document["metadata"]["tools"]["components"],
            [{"type": "application", "name": "resurgam", "version": TOOL_VERSION}],
        )
        root = first.document["metadata"]["component"]
        self.assertEqual(root["type"], "application")
        self.assertEqual(
            root["hashes"],
            [{"alg": "SHA-256", "content": ARTIFACT_SHA256}],
        )
        self.assertEqual(
            {component["purl"] for component in first.document["components"]},
            {
                "pkg:pypi/demo",
                "pkg:pypi/urllib3",
                "pkg:pypi/urllib3@2.0.7",
            },
        )
        for component in first.document["components"]:
            self.assertEqual(component["type"], "library")
            self.assertTrue(component["bom-ref"].startswith("entity_"))
            self.assertIn(
                {"name": "resurgam:entity-id", "value": component["bom-ref"]},
                component["properties"],
            )
        references = [entry["ref"] for entry in first.document["dependencies"]]
        self.assertEqual(references, sorted(references))
        self.assertEqual(len(references), 2)
        self.assertEqual(first.dependency_count, 2)
        self.assertEqual(
            [item["name"] for item in first.document["properties"]],
            [
                "resurgam:case-slug",
                "resurgam:graph-digest",
                "resurgam:coverage-gap-count",
            ],
        )
        self.assertEqual(first.document["properties"][0]["value"], "sbom-fixture")
        self.assertEqual(first.document["properties"][2]["value"], "2")
        self.assertTrue(
            any(
                "no graph-established dependency set" in item for item in first.warnings
            )
        )

    def test_package_level_dependency_is_never_pinned_to_an_observed_version(
        self,
    ) -> None:
        graph = _graph()
        dependency_record = next(
            record
            for record in graph["entities"]
            if record["kind"] == "package" and record["key"] == "pkg:pypi/urllib3"
        )
        dependency = Entity(
            kind=dependency_record["kind"],
            key=dependency_record["key"],
            label=dependency_record["label"],
            properties=dependency_record["properties"],
        )
        second_version = package_version_entity(dependency, "2.1.0")
        graph["entities"].append(second_version.to_dict())
        graph["relationships"].append(
            Relationship(
                dependency.id,
                "has-version",
                second_version.id,
                {"version": "2.1.0"},
            ).to_dict()
        )

        result = self.export(graph=graph)
        root = next(
            record
            for record in graph["entities"]
            if record["kind"] == "package" and record["key"] == "pkg:pypi/demo"
        )
        root_dependencies = next(
            record
            for record in result.document["dependencies"]
            if record["ref"] == root["id"]
        )

        self.assertEqual(root_dependencies["dependsOn"], [dependency.id])
        self.assertNotIn(
            next(
                component["bom-ref"]
                for component in result.document["components"]
                if component.get("purl") == "pkg:pypi/urllib3@2.0.7"
            ),
            root_dependencies["dependsOn"],
        )
        self.assertTrue(
            any("remain at package-level identity" in item for item in result.warnings)
        )

    def test_requirements_manifest_establishes_artifact_dependencies(self) -> None:
        graph = _graph()
        artifact_id = _artifact_id(graph)
        root_package_id = next(
            str(record["id"])
            for record in graph["entities"]
            if record["kind"] == "package" and record["key"] == "pkg:pypi/demo"
        )
        dependency_id = next(
            str(record["id"])
            for record in graph["entities"]
            if record["kind"] == "package" and record["key"] == "pkg:pypi/urllib3"
        )
        graph["entities"] = [
            record for record in graph["entities"] if record["id"] != root_package_id
        ]
        graph["relationships"] = [
            record
            for record in graph["relationships"]
            if record["source_id"] != root_package_id
            and record["target_id"] != root_package_id
        ]

        result = self.export(
            graph=graph,
            coverage=[],
            root_entity_id=artifact_id,
        )
        root_dependencies = next(
            entry
            for entry in result.document["dependencies"]
            if entry["ref"] == artifact_id
        )
        self.assertEqual(root_dependencies["dependsOn"], [dependency_id])

        graph["relationships"] = [
            record
            for record in graph["relationships"]
            if record["predicate"] != "declares-dependency"
        ]
        unknown = self.export(
            graph=graph,
            coverage=[],
            root_entity_id=artifact_id,
        )
        self.assertNotIn(
            artifact_id,
            {entry["ref"] for entry in unknown.document["dependencies"]},
        )

    def test_serial_number_is_deterministic_and_rfc4122_shaped(self) -> None:
        first = self.export(graph=_graph())
        second = self.export(graph=_graph())
        other = self.export(graph=_graph(dependency_name="requests"))
        unannotated = self.export(graph=_graph(), coverage=[])

        self.assertEqual(first.serial_number, second.serial_number)
        self.assertNotEqual(first.serial_number, other.serial_number)
        self.assertNotEqual(first.serial_number, unannotated.serial_number)
        self.assertRegex(first.serial_number, URN_UUID)
        self.assertRegex(other.serial_number, URN_UUID)
        self.assertEqual(
            _deterministic_urn_uuid("0" * 32),
            "urn:uuid:00000000-0000-5000-8000-000000000000",
        )
        self.assertEqual(
            _deterministic_urn_uuid("f" * 64),
            "urn:uuid:ffffffff-ffff-5fff-bfff-ffffffffffff",
        )
        with self.assertRaisesRegex(ValueError, "32 lowercase hex"):
            _deterministic_urn_uuid("not-a-digest")

    def test_timestamp_is_omitted_unless_supplied(self) -> None:
        default = self.export()
        self.assertNotIn("timestamp", default.document["metadata"])

        stamped = self.export(timestamp="2026-08-06T00:00:00Z")
        self.assertEqual(
            stamped.document["metadata"]["timestamp"],
            "2026-08-06T00:00:00Z",
        )
        with self.assertRaisesRegex(ValueError, "UTC offset"):
            self.export(timestamp="2026-08-06T00:00:00")
        with self.assertRaisesRegex(ValueError, "ISO 8601"):
            self.export(timestamp="whenever")
        canonical_offset = self.export(timestamp="2026-08-06T08:00:00+08:00")
        self.assertEqual(
            canonical_offset.document["metadata"]["timestamp"],
            "2026-08-06T08:00:00+08:00",
        )
        for invalid in (
            "20260806T000000+0000",
            "2026-W32-4T00:00:00+00:00",
            "2026-08-06 00:00:00+00:00",
        ):
            with (
                self.subTest(timestamp=invalid),
                self.assertRaisesRegex(ValueError, "canonical RFC 3339"),
            ):
                self.export(timestamp=invalid)

    def test_component_provenance_does_not_invent_identity_methods(self) -> None:
        graph = _graph()
        transport_observations = tuple(
            Observation(
                collector=f"collector.{mode}",
                version="1",
                mode=mode,
                source_uri=f"https://example.invalid/{mode}",
                retrieved_at="2026-07-31T12:40:00Z",
                raw_sha256=character * 64,
            )
            for mode, character in (
                ("passive", "d"),
                ("authenticated", "e"),
                ("active", "f"),
            )
        )
        graph["observations"].extend(
            observation.to_dict() for observation in transport_observations
        )
        plain_id = next(
            record["id"]
            for record in graph["entities"]
            if record.get("properties", {}).get("purl") == "pkg:pypi/demo"
        )
        graph["evidence_links"]["entities"].extend(
            {
                "entity_id": plain_id,
                "evidence_id": observation.id,
            }
            for observation in transport_observations
        )

        result = self.export(graph=graph)
        components = {
            component["purl"]: component for component in result.document["components"]
        }
        self.assertTrue(
            all("evidence" not in component for component in components.values())
        )

        versioned = components["pkg:pypi/urllib3@2.0.7"]
        versioned_provenance = [
            json.loads(item["value"])
            for item in versioned["properties"]
            if item["name"] == "resurgam:evidence-observation"
        ]
        derived, supplied = _observations()
        self.assertEqual(
            versioned_provenance,
            sorted(
                (
                    {
                        "id": observation.id,
                        "mode": observation.mode,
                        "source_uri": observation.source_uri,
                    }
                    for observation in (derived, supplied)
                ),
                key=lambda item: item["id"],
            ),
        )

        plain = components["pkg:pypi/demo"]
        plain_provenance = [
            json.loads(item["value"])
            for item in plain["properties"]
            if item["name"] == "resurgam:evidence-observation"
        ]
        expected_plain = sorted(
            [
                {
                    "id": observation.id,
                    "mode": observation.mode,
                    "source_uri": observation.source_uri,
                }
                for observation in (derived, *transport_observations)
            ],
            key=lambda item: item["id"],
        )
        self.assertEqual(plain_provenance, expected_plain)

        rendered = canonical_json(result.document)
        self.assertNotIn("source-code-analysis", rendered)
        self.assertNotIn("dynamic-analysis", rendered)
        self.assertNotIn("manifest-analysis", rendered)

    def test_coverage_records_become_annotations_with_gaps(self) -> None:
        graph = _graph()
        coverage = _coverage(graph)
        result = self.export(graph=graph, coverage=coverage)

        self.assertEqual(result.annotation_count, 1)
        annotation = result.document["annotations"][0]
        self.assertEqual(annotation["bom-ref"], f"coverage-{coverage[0]['id']}")
        self.assertEqual(annotation["timestamp"], coverage[0]["finished_at"])
        self.assertEqual(
            annotation["annotator"],
            {
                "component": {
                    "type": "application",
                    "name": "resurgam",
                    "version": TOOL_VERSION,
                }
            },
        )
        version_component = next(
            component
            for component in result.document["components"]
            if component["purl"] == "pkg:pypi/urllib3@2.0.7"
        )
        self.assertEqual(annotation["subjects"], [version_component["bom-ref"]])
        self.assertIn("package.manifest-inventory (partial)", annotation["text"])
        for gap in coverage[0]["gaps"]:
            self.assertIn(gap, annotation["text"])
            self.assertIn(gap, result.coverage_gaps)

        truncated = self.export(
            graph=graph,
            coverage=coverage,
            limits=SbomExportLimits(max_text_bytes=48),
        )
        text = truncated.document["annotations"][0]["text"]
        self.assertTrue(text.endswith("…[truncated]"))
        self.assertLessEqual(len(text.encode("utf-8")), 48)

        for maximum in (1, 2, 3, 4, 8):
            with self.subTest(maximum=maximum):
                tiny = self.export(
                    graph=graph,
                    coverage=coverage,
                    limits=SbomExportLimits(max_text_bytes=maximum),
                )
                tiny_text = tiny.document["annotations"][0]["text"]
                self.assertLessEqual(len(tiny_text.encode("utf-8")), maximum)

    def test_unannotated_coverage_and_missing_root_are_rejected_or_ignored(
        self,
    ) -> None:
        graph = _graph()
        unrelated = Coverage(
            subject_id=Subject("domain", "example.com").id,
            capability="dns.resolve-addresses",
            status="complete",
            started_at="2026-07-31T12:29:00Z",
            finished_at="2026-07-31T12:30:00Z",
            evidence_ids=(graph["observations"][0]["id"],),
            scope={"domain": "example.com"},
            gaps=(),
            details="One bounded lookup completed.",
        )
        result = self.export(graph=graph, coverage=[unrelated.to_dict()])
        self.assertEqual(result.annotation_count, 0)
        self.assertEqual(result.coverage_gaps, ())

        with self.assertRaisesRegex(ValueError, "root entity is not present"):
            self.export(graph=graph, root_entity_id="entity_" + "0" * 64)

    def test_export_caps_are_enforced(self) -> None:
        graph = _graph()
        with self.assertRaisesRegex(ValueError, "max_components cap of 1"):
            self.export(graph=graph, limits=SbomExportLimits(max_components=1))

        # One dependency per component is within the cap for this fixture.
        self.export(
            graph=graph,
            root_entity_id=_artifact_id(graph),
            limits=SbomExportLimits(max_dependencies_per_component=1),
        )

        extra = canonical_package_entity("PyPI", "certifi")
        root_package = next(
            record for record in graph["entities"] if record["key"] == "pkg:pypi/demo"
        )
        graph["entities"].append(extra.to_dict())
        graph["relationships"].append(
            Relationship(
                str(root_package["id"]),
                "depends-on",
                extra.id,
                {},
            ).to_dict()
        )
        with self.assertRaisesRegex(
            ValueError,
            "max_dependencies_per_component cap of 1",
        ):
            self.export(
                graph=graph,
                limits=SbomExportLimits(max_dependencies_per_component=1),
            )
        with self.assertRaisesRegex(ValueError, "max_annotations cap of 1"):
            duplicate = _coverage(graph) + _coverage(graph)
            duplicate[1] = dict(duplicate[1])
            duplicate[1]["id"] = "coverage_" + "0" * 64
            self.export(
                graph=graph,
                coverage=duplicate,
                limits=SbomExportLimits(max_annotations=1),
            )

    def test_export_limits_are_type_strict(self) -> None:
        for field, value in (
            ("max_components", True),
            ("max_components", 0),
            ("max_dependencies_per_component", -1),
            ("max_annotations", "8"),
            ("max_text_bytes", 1.5),
        ):
            with (
                self.subTest(field=field, value=value),
                self.assertRaisesRegex(
                    ValueError,
                    f"{field} must be a positive integer",
                ),
            ):
                SbomExportLimits(**{field: value})
        with self.assertRaisesRegex(ValueError, "tool_version"):
            build_cyclonedx_document(_graph(), (), tool_version="  ")


class SbomImportTests(unittest.TestCase):
    def test_imported_purl_entity_id_matches_derived_entity_id(self) -> None:
        derived_package = canonical_package_entity("PyPI", "urllib3")
        derived_version = package_version_entity(derived_package, "2.0.7")
        payload = _cyclonedx(
            [
                {
                    "type": "library",
                    "bom-ref": "component-1",
                    "name": "urllib3",
                    "version": "2.0.7",
                    "purl": "pkg:pypi/urllib3@2.0.7",
                }
            ]
        )

        result = parse_cyclonedx_document(payload)

        self.assertEqual(result.spec_version, "1.6")
        self.assertEqual(result.component_count, 1)
        packages = {entity.id: entity for entity in result.entities}
        self.assertIn(derived_package.id, packages)
        self.assertIn(derived_version.id, packages)
        self.assertEqual(
            packages[derived_version.id].to_dict(),
            derived_version.to_dict(),
        )
        self.assertEqual(result.component_entity_ids, (derived_version.id,))
        self.assertEqual(
            [item.predicate for item in result.relationships],
            ["has-version"],
        )

    def test_public_package_version_constructor_validates_and_versions_purls(
        self,
    ) -> None:
        package = Entity(
            "package",
            "pkg:cargo/serde?arch=x86#src",
            "serde",
            {
                "ecosystem": "cargo",
                "purl": "pkg:cargo/serde?arch=x86#src",
            },
        )

        version = package_version_entity(package, "1.0/rc1")

        self.assertEqual(
            version.key,
            "pkg:cargo/serde@1.0%2Frc1?arch=x86#src",
        )
        with self.assertRaisesRegex(ValueError, "package entity"):
            package_version_entity(Entity("domain", "example.test", "seed"), "1")
        with self.assertRaisesRegex(ValueError, "canonical bounded text"):
            package_version_entity(package, " 1.0 ")
        for invalid_version in ("1.0 rc1", "1.0\nrc1", "1.0\x7frc1"):
            with (
                self.subTest(version=invalid_version),
                self.assertRaisesRegex(ValueError, "canonical bounded text"),
            ):
                package_version_entity(package, invalid_version)
        with self.assertRaisesRegex(ValueError, "malformed or versioned"):
            package_version_entity(
                Entity(
                    "package",
                    "pkg:cargo/serde@1.0.0",
                    "serde",
                    {"ecosystem": "cargo", "purl": "pkg:cargo/serde@1.0.0"},
                ),
                "2.0.0",
            )
        with self.assertRaisesRegex(ValueError, "key must match"):
            package_version_entity(
                Entity(
                    "package",
                    "pkg:cargo/other",
                    "serde",
                    {"ecosystem": "cargo", "purl": "pkg:cargo/serde"},
                ),
                "1.0.0",
            )
        with self.assertRaisesRegex(ValueError, "malformed or versioned"):
            package_version_entity(
                Entity(
                    "package",
                    "pkg:cargo/",
                    "serde",
                    {"ecosystem": "cargo", "purl": "pkg:cargo/"},
                ),
                "1.0.0",
            )
        folded = parse_cyclonedx_document(
            _cyclonedx(
                [
                    {
                        "type": "library",
                        "name": "URL.Lib3",
                        "purl": "pkg:pypi/URL.Lib3@1.0",
                    }
                ]
            )
        )
        expected = canonical_package_entity("PyPI", "url_lib3")
        self.assertIn(expected.id, {entity.id for entity in folded.entities})
        self.assertEqual(expected.key, "pkg:pypi/url-lib3")

    def test_scoped_npm_and_unknown_ecosystem_purls_are_parsed(self) -> None:
        self.assertEqual(
            parse_package_url("pkg:npm/%40scope/name@1.2.3"),
            {
                "type": "npm",
                "ecosystem": "npm",
                "name": "@scope/name",
                "version": "1.2.3",
            },
        )
        self.assertEqual(
            parse_package_url("pkg:cargo/serde@1.0.0?arch=x86#src/lib.rs"),
            {
                "type": "cargo",
                "ecosystem": "cargo",
                "name": "serde",
                "version": "1.0.0",
            },
        )
        self.assertEqual(
            parse_package_url("pkg:pypi/urllib3")["version"],
            None,
        )
        for invalid in (
            "urllib3",
            "pkg:pypi",
            "pkg:/urllib3",
            "pkg://pypi/urllib3",
            "pkg:%2F/urllib3",
            "pkg:npm//name",
            "pkg:npm/name@",
            "pkg:npm/name%ZZ",
            "pkg:npm/na%2Fme",
        ):
            with self.subTest(purl=invalid), self.assertRaises(ValueError):
                parse_package_url(invalid)

        scoped = parse_cyclonedx_document(
            _cyclonedx(
                [
                    {
                        "type": "library",
                        "name": "@scope/name",
                        "purl": "pkg:npm/%40scope/name@1.2.3",
                    }
                ]
            )
        )
        expected = canonical_package_entity("npm", "@scope/name")
        self.assertIn(expected.id, {entity.id for entity in scoped.entities})

    def test_invalid_utf8_percent_encoding_cannot_collapse_package_ids(self) -> None:
        invalid_purls = (
            "pkg:cargo/%FF@1",
            "pkg:cargo/%FE@1",
            "pkg:cargo/serde@%FF",
        )
        for purl in invalid_purls:
            with (
                self.subTest(purl=purl),
                self.assertRaisesRegex(ValueError, "valid UTF-8 percent encoding"),
            ):
                parse_package_url(purl)

        result = parse_cyclonedx_document(
            _cyclonedx(
                [
                    {"type": "library", "name": "first", "purl": invalid_purls[0]},
                    {"type": "library", "name": "second", "purl": invalid_purls[1]},
                ]
            )
        )
        self.assertEqual(result.component_count, 0)
        self.assertEqual(result.component_entity_ids, ())
        self.assertEqual(len(result.skipped), 2)
        self.assertTrue(
            all(
                "valid UTF-8 percent encoding" in str(record["reason"])
                for record in result.skipped
            )
        )

    def test_dependencies_become_asserted_depends_on_edges(self) -> None:
        payload = _cyclonedx(
            [
                {
                    "type": "library",
                    "bom-ref": "root-component",
                    "name": "demo",
                    "purl": "pkg:pypi/demo@1.0.0",
                },
                {
                    "type": "library",
                    "bom-ref": "dependency-component",
                    "name": "urllib3",
                    "purl": "pkg:pypi/urllib3@2.0.7",
                },
            ],
            [
                {
                    "ref": "root-component",
                    "dependsOn": ["dependency-component", "missing-component"],
                },
                {"ref": "dependency-component", "dependsOn": []},
            ],
        )

        result = parse_cyclonedx_document(payload)

        depends = [
            item for item in result.relationships if item.predicate == "depends-on"
        ]
        self.assertEqual(len(depends), 1)
        self.assertEqual(
            dict(depends[0].properties),
            {"basis": "supplied-sbom", "source_bom_ref": "root-component"},
        )
        self.assertTrue(
            any(
                record["kind"] == "dependency-edge"
                and record["depends_on"] == "missing-component"
                for record in result.skipped
            )
        )
        self.assertTrue(
            any("did not resolve" in warning for warning in result.warnings)
        )

    def test_bom_ref_cannot_shadow_another_components_package_url(self) -> None:
        alpha_purl = "pkg:pypi/alpha@1.0.0"
        payload = _cyclonedx(
            [
                {
                    "type": "library",
                    "bom-ref": "alpha-component",
                    "name": "alpha",
                    "purl": alpha_purl,
                },
                {
                    "type": "library",
                    "bom-ref": alpha_purl,
                    "name": "bravo",
                    "purl": "pkg:pypi/bravo@1.0.0",
                },
            ]
        )

        with self.assertRaisesRegex(ValueError, "bom-ref collides"):
            parse_cyclonedx_document(payload)

    def test_a_shadowing_purl_alias_never_misattributes_a_dependency_edge(
        self,
    ) -> None:
        # CycloneDX resolves a dependency ``ref`` against declared bom-refs
        # first, so ``pkg:pypi/alpha@1.0.0`` below is bravo's identifier, not
        # alpha's package URL. Resolving both in one namespace would commit
        # "alpha depends-on charlie" as an asserted claim.
        alpha_purl = "pkg:pypi/alpha@1.0.0"
        charlie_purl = "pkg:pypi/charlie@1.0.0"
        alpha = {
            "type": "library",
            "bom-ref": "X",
            "name": "alpha",
            "purl": alpha_purl,
        }
        bravo = {
            "type": "library",
            "bom-ref": alpha_purl,
            "name": "bravo",
            "purl": "pkg:pypi/bravo@1.0.0",
        }
        charlie = {
            "type": "library",
            "bom-ref": "Z",
            "name": "charlie",
            "purl": charlie_purl,
        }
        shadowed = _cyclonedx(
            [alpha, bravo, charlie],
            [{"ref": alpha_purl, "dependsOn": ["Z"]}],
        )

        with self.assertRaisesRegex(ValueError, "bom-ref collides"):
            parse_cyclonedx_document(shadowed)

        unambiguous = _cyclonedx(
            [alpha, charlie],
            [{"ref": "X", "dependsOn": [charlie_purl]}],
        )

        result = parse_cyclonedx_document(unambiguous)

        entities = {entity.id: entity for entity in result.entities}
        depends = [
            item for item in result.relationships if item.predicate == "depends-on"
        ]
        self.assertEqual(len(depends), 1)
        self.assertEqual(entities[depends[0].source_id].key, "pkg:pypi/alpha@1.0.0")
        self.assertEqual(entities[depends[0].target_id].key, "pkg:pypi/charlie@1.0.0")
        self.assertEqual(dict(depends[0].properties)["source_bom_ref"], "X")

    def test_duplicate_bom_refs_are_rejected(self) -> None:
        payload = _cyclonedx(
            [
                {
                    "type": "library",
                    "bom-ref": "duplicate",
                    "name": "alpha",
                    "purl": "pkg:pypi/alpha@1.0.0",
                },
                {
                    "type": "library",
                    "bom-ref": "duplicate",
                    "name": "bravo",
                    "purl": "pkg:pypi/bravo@1.0.0",
                },
            ]
        )

        with self.assertRaisesRegex(ValueError, "bom-ref is duplicated"):
            parse_cyclonedx_document(payload)

    def test_unambiguous_package_urls_are_dependency_reference_fallbacks(
        self,
    ) -> None:
        alpha_purl = "pkg:pypi/alpha@1.0.0"
        bravo_purl = "pkg:pypi/bravo@1.0.0"
        payload = _cyclonedx(
            [
                {"type": "library", "name": "alpha", "purl": alpha_purl},
                {"type": "library", "name": "bravo", "purl": bravo_purl},
            ],
            [{"ref": alpha_purl, "dependsOn": [bravo_purl]}],
        )

        result = parse_cyclonedx_document(payload)
        alpha = package_version_entity(
            canonical_package_entity("PyPI", "alpha"),
            "1.0.0",
        )
        bravo = package_version_entity(
            canonical_package_entity("PyPI", "bravo"),
            "1.0.0",
        )

        self.assertEqual(
            [
                (item.source_id, item.target_id)
                for item in result.relationships
                if item.predicate == "depends-on"
            ],
            [(alpha.id, bravo.id)],
        )

    def test_self_dependency_has_an_explicit_canonicalisation_reason(self) -> None:
        payload = _cyclonedx(
            [
                {
                    "type": "library",
                    "bom-ref": "component",
                    "name": "demo",
                    "purl": "pkg:pypi/demo@1.0.0",
                }
            ],
            [{"ref": "component", "dependsOn": ["component"]}],
        )

        result = parse_cyclonedx_document(payload)

        self.assertFalse(
            any(item.predicate == "depends-on" for item in result.relationships)
        )
        self.assertEqual(
            result.skipped[0]["reason"],
            "dependency resolves to the same canonical component",
        )
        self.assertTrue(
            any("same canonical component" in warning for warning in result.warnings)
        )
        self.assertFalse(
            any("did not resolve" in warning for warning in result.warnings)
        )

    def test_import_rejects_wrong_format_and_spec_version(self) -> None:
        cases = (
            (json.dumps({"bomFormat": "SPDX", "specVersion": "1.6"}), "bomFormat"),
            (
                json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.2"}),
                "specVersion",
            ),
            (json.dumps(["not", "an", "object"]), "must be a JSON object"),
            ("{not json", "not valid JSON"),
        )
        for payload, message in cases:
            with (
                self.subTest(payload=payload[:24]),
                self.assertRaisesRegex(ValueError, message),
            ):
                parse_cyclonedx_document(payload.encode("utf-8"))
        with self.assertRaises(TypeError):
            parse_cyclonedx_document("{}")  # type: ignore[arg-type]

    def test_import_skips_components_without_a_purl(self) -> None:
        payload = _cyclonedx(
            [
                {"type": "library", "bom-ref": "no-purl", "name": "mystery"},
                "not an object",
                {
                    "type": "library",
                    "name": "broken",
                    "purl": "pkg:pypi/not a name@1",
                },
                {
                    "type": "library",
                    "name": "urllib3",
                    "purl": "pkg:pypi/urllib3@2.0.7",
                },
            ]
        )

        result = parse_cyclonedx_document(payload)

        self.assertEqual(result.component_count, 1)
        self.assertEqual(len(result.skipped), 3)
        self.assertEqual(
            {record["reason"] for record in result.skipped},
            {
                "component has no package URL",
                "component is not a JSON object",
                "unparsable package URL: package URL cannot contain control "
                "text or malformed percent encoding",
            },
        )
        self.assertTrue(
            any(
                "1 components without a package URL were not imported." == warning
                for warning in result.warnings
            )
        )
        self.assertEqual(
            {entity.kind for entity in result.entities},
            {"package", "package-version"},
        )

    def test_import_skips_an_unusable_long_version_and_continues(self) -> None:
        long_version = "v" * 513
        payload = _cyclonedx(
            [
                {
                    "type": "library",
                    "bom-ref": "too-long",
                    "name": "broken",
                    "purl": f"pkg:cargo/broken@{long_version}",
                },
                {
                    "type": "library",
                    "bom-ref": "valid",
                    "name": "serde",
                    "purl": "pkg:cargo/serde@1.0.0",
                },
            ]
        )

        result = parse_cyclonedx_document(payload)

        self.assertEqual(result.component_count, 1)
        self.assertEqual(len(result.component_entity_ids), 1)
        self.assertEqual(len(result.skipped), 1)
        self.assertTrue(
            str(result.skipped[0]["reason"]).startswith("unusable package identity:")
        )
        self.assertTrue(
            any("unusable package identity" in warning for warning in result.warnings)
        )

    def test_qualified_purls_converge_on_one_base_package_identity(self) -> None:
        payload = _cyclonedx(
            [
                {
                    "type": "library",
                    "bom-ref": "qualified",
                    "name": "serde",
                    "purl": "pkg:cargo/serde@1.0.0?arch=x86#src/lib.rs",
                },
                {
                    "type": "library",
                    "bom-ref": "plain",
                    "name": "serde",
                    "purl": "pkg:cargo/serde@1.0.0",
                },
            ]
        )

        result = parse_cyclonedx_document(payload)

        self.assertEqual(
            sorted(entity.key for entity in result.entities),
            ["pkg:cargo/serde", "pkg:cargo/serde@1.0.0"],
        )
        self.assertEqual(len(result.entities), 2)
        self.assertEqual(len(result.component_entity_ids), 1)
        package = next(entity for entity in result.entities if entity.kind == "package")
        self.assertEqual(
            dict(package.properties)["purl"],
            "pkg:cargo/serde",
        )
        version = next(
            entity for entity in result.entities if entity.kind == "package-version"
        )
        self.assertEqual(
            dict(version.properties)["purl"],
            "pkg:cargo/serde@1.0.0",
        )

    def test_deeply_nested_document_is_rejected_before_it_recurses(self) -> None:
        payload = (
            b'{"bomFormat":"CycloneDX","specVersion":"1.6","components":['
            + b"[" * 60_000
            + b"]" * 60_000
            + b"]}"
        )

        with self.assertRaisesRegex(ValueError, "max_nesting_depth cap of 64"):
            parse_cyclonedx_document(payload)

        # With the structural cap lifted the parser itself would recurse; the
        # boundary must still surface a ValueError, never a RecursionError.
        with self.assertRaisesRegex(ValueError, "nests too deeply"):
            parse_cyclonedx_document(
                payload,
                limits=SbomImportLimits(max_nesting_depth=1_000_000),
            )

    def test_nesting_scan_ignores_brackets_inside_json_strings(self) -> None:
        payload = _cyclonedx(
            [
                {
                    "type": "library",
                    "bom-ref": "[{" * 200,
                    # A backslash-escaped quote inside the value: the scan has
                    # to keep counting the rest of it as string, not structure.
                    "name": 'urllib3 [\\"' + "{[" * 200,
                    "purl": "pkg:pypi/urllib3@2.0.7",
                }
            ]
        )

        result = parse_cyclonedx_document(
            payload,
            limits=SbomImportLimits(max_nesting_depth=4),
        )

        self.assertEqual(result.component_count, 1)
        with self.assertRaisesRegex(ValueError, "max_nesting_depth cap of 2"):
            parse_cyclonedx_document(
                payload,
                limits=SbomImportLimits(max_nesting_depth=2),
            )

    def test_import_caps_are_enforced(self) -> None:
        components = [
            {
                "type": "library",
                "bom-ref": f"component-{index}",
                "name": f"pkg{index}",
                "purl": f"pkg:pypi/pkg{index}@1.0.0",
            }
            for index in range(3)
        ]
        payload = _cyclonedx(components)
        with self.assertRaisesRegex(ValueError, "max_components cap of 2"):
            parse_cyclonedx_document(payload, limits=SbomImportLimits(max_components=2))

        dependencies = [
            {
                "ref": "component-0",
                "dependsOn": ["component-1", "component-2"],
            }
        ]
        with self.assertRaisesRegex(ValueError, "max_dependencies cap of 1"):
            parse_cyclonedx_document(
                _cyclonedx(components, dependencies),
                limits=SbomImportLimits(max_dependencies=1),
            )
        with self.assertRaisesRegex(ValueError, "max_dependencies cap of 1"):
            parse_cyclonedx_document(
                _cyclonedx(components[:1], [{"ref": "component-0"}, {"ref": "x"}]),
                limits=SbomImportLimits(max_dependencies=1),
            )
        with self.assertRaisesRegex(ValueError, "max_document_bytes cap of 8"):
            parse_cyclonedx_document(
                payload,
                limits=SbomImportLimits(max_document_bytes=8),
            )
        with self.assertRaisesRegex(ValueError, "max_string_bytes cap of 8"):
            parse_cyclonedx_document(
                payload,
                limits=SbomImportLimits(max_string_bytes=8),
            )

    def test_import_limits_are_type_strict(self) -> None:
        for field, value in (
            ("max_document_bytes", True),
            ("max_components", 0),
            ("max_dependencies", -1),
            ("max_string_bytes", "8"),
            ("max_nesting_depth", True),
        ):
            with (
                self.subTest(field=field, value=value),
                self.assertRaisesRegex(
                    ValueError,
                    f"{field} must be a positive integer",
                ),
            ):
                SbomImportLimits(**{field: value})


if __name__ == "__main__":
    unittest.main()
