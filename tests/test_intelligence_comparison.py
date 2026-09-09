from __future__ import annotations

import unittest

from resurgam._json import canonical_json, stable_digest
from resurgam.intelligence.comparison import build_artifact_comparison


class ArtifactComparisonTests(unittest.TestCase):
    def test_wheel_entry_point_version_churn_is_not_a_change(self) -> None:
        before = _analysis("1", "3", version="1", dependencies=())
        after = _analysis("2", "4", version="2", dependencies=())
        _add_wheel_entry_point(before, "urllib3-1.dist-info", "module:main")
        _add_wheel_entry_point(after, "urllib3-2.dist-info", "module:main")
        report = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=before,
            candidate_analysis=after,
            question="Did the command entry point change?",
            created_at="2026-09-09T00:00:00Z",
        )
        self.assertEqual(
            [
                change
                for change in report["changes"]
                if change["subject"]["kind"] == "package-entry-point"
            ],
            [],
        )

    def test_wheel_entry_point_target_change_remains_one_modification(self) -> None:
        before = _analysis("1", "3", version="1", dependencies=())
        after = _analysis("2", "4", version="2", dependencies=())
        _add_wheel_entry_point(before, "urllib3-1.dist-info", "module:main")
        _add_wheel_entry_point(after, "urllib3-2.dist-info", "module:new_main")
        report = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=before,
            candidate_analysis=after,
            question="Did the command entry point change?",
            created_at="2026-09-09T00:00:00Z",
        )
        changes = [
            change
            for change in report["changes"]
            if change["subject"]["kind"] == "package-entry-point"
        ]
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["kind"], "modified")
        self.assertEqual(changes[0]["before"]["target"], "module:main")
        self.assertEqual(changes[0]["after"]["target"], "module:new_main")

    def test_wheel_entry_point_normalization_preserves_distribution_identity(
        self,
    ) -> None:
        before = _analysis("1", "3", version="1", dependencies=())
        after = _analysis("2", "4", version="2", dependencies=())
        _add_wheel_entry_point(before, "first-1.dist-info", "module:main")
        _add_wheel_entry_point(after, "second-2.dist-info", "module:main")
        report = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=before,
            candidate_analysis=after,
            question="Did the command entry point change?",
            created_at="2026-09-09T00:00:00Z",
        )
        changes = [
            change
            for change in report["changes"]
            if change["subject"]["kind"] == "package-entry-point"
        ]
        self.assertEqual({change["kind"] for change in changes}, {"added", "removed"})

    def test_colliding_wheel_paths_remain_partial_without_removal_claims(self) -> None:
        before = _analysis("1", "3", version="1", dependencies=())
        after = _analysis("2", "4", version="2", dependencies=())
        _add_wheel_entry_point(before, "urllib3-1.dist-info", "module:main")
        _add_wheel_entry_point(before, "urllib3-2.dist-info", "module:new_main")
        _add_wheel_entry_point(after, "urllib3-3.dist-info", "module:main")
        for baseline, candidate in ((before, after), (after, before)):
            with self.subTest(ambiguous_baseline=baseline is before):
                report = build_artifact_comparison(
                    baseline_artifact=_artifact(
                        baseline["properties"]["artifact_sha256"][0], size=100
                    ),
                    candidate_artifact=_artifact(
                        candidate["properties"]["artifact_sha256"][0], size=100
                    ),
                    baseline_analysis=baseline,
                    candidate_analysis=candidate,
                    question="Did the command entry point change?",
                    created_at="2026-09-09T00:00:00Z",
                )
                composition = next(
                    item for item in report["dimensions"] if item["id"] == "composition"
                )
                self.assertEqual(composition["coverage_status"], "partial")
                self.assertTrue(
                    any(
                        "normalization was ambiguous" in gap
                        for gap in composition["gaps"]
                    )
                )
                self.assertFalse(
                    any(
                        change["subject"]["kind"] == "package-entry-point"
                        for change in report["changes"]
                    )
                )

    def test_comparison_is_deterministic_bounded_and_explicit_about_gaps(self) -> None:
        baseline_artifact = _artifact("1", size=100)
        candidate_artifact = _artifact("2", size=120)
        baseline_analysis = _analysis(
            "1",
            "3",
            version="1.0.0",
            dependencies=("react",),
        )
        candidate_analysis = _analysis(
            "2",
            "4",
            version="1.1.0",
            dependencies=("react", "zod"),
        )
        arguments = {
            "baseline_artifact": baseline_artifact,
            "candidate_artifact": candidate_artifact,
            "baseline_analysis": baseline_analysis,
            "candidate_analysis": candidate_analysis,
            "baseline_evidence_ids": ("observation_" + "5" * 64,),
            "candidate_evidence_ids": ("observation_" + "6" * 64,),
            "baseline_observed_at": "2026-08-04T00:00:00Z",
            "candidate_observed_at": "2026-08-04T00:01:00Z",
            "baseline_static_documents": _static_documents(("puts",)),
            "candidate_static_documents": _static_documents(("puts", "malloc")),
            "question": "What changed?",
            "created_at": "2026-08-04T00:02:00Z",
            "max_changes": 2,
        }

        first = build_artifact_comparison(**arguments)
        second = build_artifact_comparison(**arguments)

        self.assertEqual(second, first)
        self.assertEqual(first["status"], "partial")
        self.assertEqual(
            first["disposition"]["status"],
            "observed-field-delta",
        )
        self.assertEqual(len(first["changes"]), 2)
        self.assertTrue(first["truncated"]["changes"])
        self.assertGreater(first["change_counts"]["observed"], 2)
        self.assertEqual(first["change_counts"]["retained"], 2)
        dimensions = {item["id"]: item for item in first["dimensions"]}
        self.assertEqual(
            dimensions["artifact"]["label"],
            "Artifact identity and envelope",
        )
        self.assertEqual(dimensions["composition"]["change_status"], "changed")
        self.assertEqual(
            dimensions["composition"]["counts"],
            {"added": 1, "removed": 0, "modified": 1},
        )
        self.assertEqual(dimensions["static"]["change_status"], "changed")
        for identifier in ("vulnerability-applicability", "reachability", "behavior"):
            self.assertEqual(
                dimensions[identifier]["change_status"],
                "not-compared",
            )
            self.assertEqual(
                dimensions[identifier]["coverage_status"],
                "unavailable",
            )
        rendered = canonical_json(first)
        self.assertNotIn('"safe"', rendered)
        self.assertNotIn('"verified"', rendered)

    def test_incomplete_baseline_does_not_create_an_addition_claim(self) -> None:
        baseline = _analysis("1", "3", version="1.0.0", dependencies=())
        baseline["properties"]["ecosystem"]["status"] = "partial"
        baseline["properties"]["ecosystem"]["truncated"] = {"dependencies": True}
        candidate = _analysis(
            "2",
            "4",
            version="1.0.0",
            dependencies=("zod",),
        )

        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=baseline,
            candidate_analysis=candidate,
            question="Was a dependency added?",
            created_at="2026-08-04T00:00:00Z",
        )

        composition = next(
            item for item in result["dimensions"] if item["id"] == "composition"
        )
        self.assertEqual(composition["coverage_status"], "partial")
        self.assertEqual(composition["counts"]["added"], 0)
        self.assertTrue(
            any("not classified as additions" in gap for gap in composition["gaps"])
        )
        self.assertEqual(result["disposition"]["status"], "observed-field-delta")

    def test_free_text_question_is_context_and_is_not_adjudicated(self) -> None:
        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=_analysis("1", "3", version="1.0.0", dependencies=()),
            candidate_analysis=_analysis("2", "4", version="1.0.0", dependencies=()),
            baseline_static_documents=_static_documents(()),
            candidate_static_documents=_static_documents(()),
            question="Is the candidate safe to deploy?",
            created_at="2026-08-04T00:00:00Z",
        )

        self.assertEqual(result["question"], "Is the candidate safe to deploy?")
        self.assertEqual(result["question_status"], "context-only")
        self.assertEqual(result["disposition"]["status"], "observed-field-delta")
        content_change = next(
            change
            for change in result["changes"]
            if change["subject"]["key"] == "sha256"
        )
        self.assertEqual(content_change["kind"], "modified")
        self.assertIn("not automatically adjudicated", result["disposition"]["caveat"])

    def test_incompatible_methodology_suppresses_directional_claims(self) -> None:
        baseline = _analysis(
            "1",
            "3",
            version="1.0.0",
            dependencies=(),
            method_revision="1",
        )
        candidate = _analysis(
            "2",
            "4",
            version="1.0.0",
            dependencies=("zod",),
            method_revision="2",
        )

        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=baseline,
            candidate_analysis=candidate,
            baseline_static_documents=_static_documents(()),
            candidate_static_documents=_static_documents(()),
            question="Was a dependency added?",
            created_at="2026-08-04T00:00:00Z",
        )

        composition = next(
            item for item in result["dimensions"] if item["id"] == "composition"
        )
        self.assertEqual(composition["coverage_status"], "partial")
        self.assertEqual(composition["methodology"]["status"], "incompatible")
        self.assertEqual(composition["counts"]["added"], 0)
        self.assertTrue(
            any("fingerprints differ" in gap for gap in composition["gaps"])
        )

    def test_non_runnable_artifacts_do_not_advertise_verify_command(self) -> None:
        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=_analysis("1", "3", version="1", dependencies=()),
            candidate_analysis=_analysis("2", "4", version="1", dependencies=()),
            question="What changed?",
            created_at="2026-08-04T00:00:00Z",
        )

        behavior = next(
            step
            for step in result["next_steps"]
            if step["capability"] == "behavior.differential"
        )
        self.assertEqual(behavior["command"], "Not available for these artifacts.")
        self.assertIn("target-specific harness", behavior["reason"])

    def test_oversized_change_values_are_replaced_by_digest_receipts(self) -> None:
        baseline = _analysis("1", "3", version="1", dependencies=())
        candidate = _analysis("2", "4", version="1", dependencies=())
        _replace_dependencies(baseline, ("small",))
        _replace_dependencies(candidate, ("x" * 20_000,))

        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=baseline,
            candidate_analysis=candidate,
            question="What changed?",
            created_at="2026-08-04T00:00:00Z",
        )

        dependency_change = next(
            change
            for change in result["changes"]
            if change["subject"]["kind"] == "dependency-declaration"
        )
        self.assertEqual(
            dependency_change["after"]["schema_version"],
            "resurgam.artifact-comparison-omitted-value.v1",
        )
        self.assertTrue(dependency_change["after"]["omitted"])
        self.assertGreater(dependency_change["after"]["bytes"], 4_096)

    def test_unavailable_symbols_do_not_create_a_removal_claim(self) -> None:
        baseline = _analysis(
            "1",
            "3",
            version="1.0.0",
            dependencies=(),
            symbols=True,
        )
        candidate = _analysis(
            "2",
            "4",
            version="1.0.0",
            dependencies=(),
            symbols=False,
            static_warnings=("symbol parser unavailable",),
        )

        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=baseline,
            candidate_analysis=candidate,
            baseline_static_documents=_static_documents(("puts",)),
            candidate_static_documents=_static_documents(()),
            question="Was puts removed?",
            created_at="2026-08-04T00:00:00Z",
        )

        static = next(item for item in result["dimensions"] if item["id"] == "static")
        self.assertEqual(static["coverage_status"], "partial")
        self.assertTrue(any("symbol extraction" in gap for gap in static["gaps"]))
        self.assertTrue(
            any("symbol parser unavailable" in gap for gap in static["gaps"])
        )
        self.assertFalse(
            any(
                change["kind"] == "removed"
                and change["subject"]["kind"] == "native-import"
                for change in result["changes"]
            )
        )

    def test_incomplete_symbol_document_does_not_create_a_removal_claim(self) -> None:
        candidate_documents = _static_documents(())
        imports_document = candidate_documents["imports.json"]
        assert isinstance(imports_document, dict)
        imports_document["status"] = "partial"
        imports_document["warnings"] = ["symbol limit reached"]

        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=_analysis("1", "3", version="1.0.0", dependencies=()),
            candidate_analysis=_analysis("2", "4", version="1.0.0", dependencies=()),
            baseline_static_documents=_static_documents(("puts",)),
            candidate_static_documents=candidate_documents,
            question="Was puts removed?",
            created_at="2026-08-04T00:00:00Z",
        )

        static = next(item for item in result["dimensions"] if item["id"] == "static")
        self.assertEqual(static["coverage_status"], "partial")
        self.assertTrue(any("imports.json" in gap for gap in static["gaps"]))
        self.assertFalse(
            any(
                change["kind"] == "removed"
                and change["subject"]["kind"] == "native-import"
                for change in result["changes"]
            )
        )

    def test_digest_layer_identity_avoids_ordinal_shift_noise(self) -> None:
        baseline = _analysis("1", "3", version="1", dependencies=())
        candidate = _analysis("2", "4", version="1", dependencies=())
        baseline["properties"]["container"] = _container_summary(("a", "b"))
        candidate["properties"]["container"] = _container_summary(("a", "x", "b"))

        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=baseline,
            candidate_analysis=candidate,
            baseline_static_documents=_static_documents(()),
            candidate_static_documents=_static_documents(()),
            question="What container layer changed?",
            created_at="2026-08-04T00:00:00Z",
        )

        container = next(
            item for item in result["dimensions"] if item["id"] == "container"
        )
        self.assertEqual(
            container["counts"],
            {"added": 1, "removed": 0, "modified": 1},
        )

    def test_three_colliding_records_form_an_order_independent_flat_multiset(
        self,
    ) -> None:
        baseline = _analysis("1", "3", version="1", dependencies=())
        candidate_forward = _analysis("2", "4", version="1", dependencies=())
        candidate_reverse = _analysis("2", "4", version="1", dependencies=())
        _replace_dependencies(candidate_forward, (">=1", ">=2", ">=3"))
        _replace_dependencies(candidate_reverse, (">=3", ">=2", ">=1"))

        arguments = {
            "baseline_artifact": _artifact("1", size=100),
            "candidate_artifact": _artifact("2", size=100),
            "baseline_analysis": baseline,
            "baseline_static_documents": _static_documents(()),
            "candidate_static_documents": _static_documents(()),
            "question": "What dependency declarations changed?",
            "created_at": "2026-08-04T00:00:00Z",
        }
        forward = build_artifact_comparison(
            **arguments,
            candidate_analysis=candidate_forward,
        )
        reverse = build_artifact_comparison(
            **arguments,
            candidate_analysis=candidate_reverse,
        )

        self.assertEqual(reverse, forward)
        dependency_change = next(
            change
            for change in forward["changes"]
            if change["subject"]["kind"] == "dependency-declaration"
        )
        after = dependency_change["after"]
        self.assertEqual(
            after["schema_version"],
            "resurgam.artifact-comparison-fact-multiset.v1",
        )
        self.assertEqual(after["cardinality"], 3)
        self.assertEqual(len(after["members"]), 3)
        self.assertEqual(
            [member["records"]["literal"] for member in after["members"]],
            [">=1", ">=2", ">=3"],
        )

    def test_verified_shipped_members_use_normalized_paths_and_own_evidence(
        self,
    ) -> None:
        baseline_decomposition = _decomposition(
            "1",
            (
                ("urllib3/__init__.py", "a", 10),
                ("urllib3-2.6.3.dist-info/METADATA", "c", 20),
            ),
            evidence_digit="7",
            wheel_root="urllib3-2.6.3.dist-info",
        )
        candidate_decomposition = _decomposition(
            "2",
            (
                ("urllib3/__init__.py", "b", 11),
                ("urllib3-2.7.0.dist-info/METADATA", "c", 20),
                ("urllib3/new.py", "d", 4),
            ),
            evidence_digit="8",
            wheel_root="urllib3-2.7.0.dist-info",
        )

        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=101),
            baseline_analysis=_analysis("1", "3", version="2.6.3", dependencies=()),
            candidate_analysis=_analysis("2", "4", version="2.7.0", dependencies=()),
            baseline_decomposition=baseline_decomposition,
            candidate_decomposition=candidate_decomposition,
            question="Which shipped files changed?",
            created_at="2026-08-04T00:00:00Z",
        )

        dimension = next(
            item for item in result["dimensions"] if item["id"] == "shipped-files"
        )
        self.assertEqual(dimension["coverage_status"], "complete")
        self.assertEqual(dimension["methodology"]["status"], "comparable")
        self.assertEqual(
            dimension["counts"],
            {"added": 1, "removed": 0, "modified": 1},
        )
        member_changes = [
            change
            for change in result["changes"]
            if change["subject"]["kind"] == "shipped-file"
        ]
        self.assertEqual(len(member_changes), 2)
        modified = next(
            change for change in member_changes if change["kind"] == "modified"
        )
        added = next(change for change in member_changes if change["kind"] == "added")
        self.assertEqual(
            modified["evidence_ids"],
            ["observation_" + "7" * 64, "observation_" + "8" * 64],
        )
        self.assertEqual(added["evidence_ids"], ["observation_" + "8" * 64])
        self.assertFalse(
            any(
                "dist-info/METADATA" in change["subject"]["key"]
                for change in member_changes
            )
        )

    def test_partial_member_inventory_suppresses_removal_claims(self) -> None:
        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=_analysis("1", "3", version="1", dependencies=()),
            candidate_analysis=_analysis("2", "4", version="1", dependencies=()),
            baseline_decomposition=_decomposition(
                "1",
                (("old.py", "a", 10),),
                evidence_digit="7",
            ),
            candidate_decomposition=_decomposition(
                "2",
                (),
                evidence_digit="8",
                status="partial",
                skipped_reason="member-expanded-byte-limit",
            ),
            question="Was old.py removed?",
            created_at="2026-08-04T00:00:00Z",
        )

        dimension = next(
            item for item in result["dimensions"] if item["id"] == "shipped-files"
        )
        self.assertEqual(dimension["coverage_status"], "partial")
        self.assertEqual(dimension["counts"]["removed"], 0)
        self.assertFalse(
            any(
                change["kind"] == "removed"
                and change["subject"]["kind"] == "shipped-file"
                for change in result["changes"]
            )
        )

    def test_overlong_skipped_member_path_remains_partial(self) -> None:
        candidate_decomposition = _decomposition(
            "2",
            (),
            evidence_digit="8",
            status="partial",
            skipped_reason="overlong-member-path",
            skipped_path="x" * (20 * 1024),
        )
        receipt = candidate_decomposition["receipt"]
        assert isinstance(receipt, dict)
        counts = receipt["counts"]
        assert isinstance(counts, dict)
        counts["regular_entries_seen"] = 0

        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=_analysis("1", "3", version="1", dependencies=()),
            candidate_analysis=_analysis("2", "4", version="1", dependencies=()),
            baseline_decomposition=_decomposition(
                "1",
                (),
                evidence_digit="7",
            ),
            candidate_decomposition=candidate_decomposition,
            question="Was every archive member compared?",
            created_at="2026-08-04T00:00:00Z",
        )

        dimension = next(
            item for item in result["dimensions"] if item["id"] == "shipped-files"
        )
        self.assertEqual(dimension["coverage_status"], "partial")
        self.assertEqual(
            dimension["counts"],
            {"added": 0, "removed": 0, "modified": 0},
        )
        self.assertTrue(any("overlong-member-path" in gap for gap in dimension["gaps"]))

    def test_emitted_member_path_uses_verified_receipt_limit(self) -> None:
        member_path = "x" * 5000
        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=101),
            baseline_analysis=_analysis("1", "3", version="1", dependencies=()),
            candidate_analysis=_analysis("2", "4", version="1", dependencies=()),
            baseline_decomposition=_decomposition(
                "1",
                ((member_path, "a", 10),),
                evidence_digit="7",
                max_path_bytes=8192,
            ),
            candidate_decomposition=_decomposition(
                "2",
                ((member_path, "b", 11),),
                evidence_digit="8",
                max_path_bytes=8192,
            ),
            question="Did the long archive member change?",
            created_at="2026-08-04T00:00:00Z",
        )

        dimension = next(
            item for item in result["dimensions"] if item["id"] == "shipped-files"
        )
        self.assertEqual(dimension["coverage_status"], "complete")
        self.assertEqual(
            dimension["counts"],
            {"added": 0, "removed": 0, "modified": 1},
        )

    def test_member_method_mismatch_suppresses_directional_claims(self) -> None:
        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=_analysis("1", "3", version="1", dependencies=()),
            candidate_analysis=_analysis("2", "4", version="1", dependencies=()),
            baseline_decomposition=_decomposition(
                "1",
                (),
                evidence_digit="7",
                method_revision="1",
            ),
            candidate_decomposition=_decomposition(
                "2",
                (("new.py", "a", 10),),
                evidence_digit="8",
                method_revision="2",
            ),
            question="Was new.py added?",
            created_at="2026-08-04T00:00:00Z",
        )

        dimension = next(
            item for item in result["dimensions"] if item["id"] == "shipped-files"
        )
        self.assertEqual(dimension["methodology"]["status"], "incompatible")
        self.assertEqual(dimension["counts"]["added"], 0)

    def test_duplicate_member_paths_are_compared_as_a_multiset(self) -> None:
        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=_analysis("1", "3", version="1", dependencies=()),
            candidate_analysis=_analysis("2", "4", version="1", dependencies=()),
            baseline_decomposition=_decomposition(
                "1",
                (("same.py", "a", 10), ("same.py", "b", 11)),
                evidence_digit="7",
            ),
            candidate_decomposition=_decomposition(
                "2",
                (("same.py", "a", 10), ("same.py", "c", 12)),
                evidence_digit="8",
            ),
            question="Which duplicate occurrence changed?",
            created_at="2026-08-04T00:00:00Z",
        )

        changes = [
            change
            for change in result["changes"]
            if change["subject"]["kind"] == "shipped-file"
        ]
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["kind"], "modified")
        self.assertEqual(changes[0]["subject"]["key"], "archive-path:same.py")
        self.assertEqual(changes[0]["before"]["cardinality"], 2)
        self.assertEqual(changes[0]["after"]["cardinality"], 2)

    def test_duplicate_member_removal_is_one_multiset_change(self) -> None:
        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=_analysis("1", "3", version="1", dependencies=()),
            candidate_analysis=_analysis("2", "4", version="1", dependencies=()),
            baseline_decomposition=_decomposition(
                "1",
                (("same.py", "a", 10), ("same.py", "b", 11)),
                evidence_digit="7",
            ),
            candidate_decomposition=_decomposition(
                "2",
                (("same.py", "b", 11),),
                evidence_digit="8",
            ),
            question="Which duplicate member changed?",
            created_at="2026-08-04T00:00:00Z",
        )

        changes = [
            change
            for change in result["changes"]
            if change["subject"]["kind"] == "shipped-file"
        ]
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["kind"], "modified")
        self.assertEqual(changes[0]["before"]["cardinality"], 2)
        self.assertNotEqual(changes[0]["after"].get("cardinality"), 2)

    def test_wheel_normalization_preserves_distribution_identity(self) -> None:
        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=_analysis("1", "3", version="1", dependencies=()),
            candidate_analysis=_analysis("2", "4", version="1", dependencies=()),
            baseline_decomposition=_decomposition(
                "1",
                (("foo-1.0.dist-info/METADATA", "a", 10),),
                evidence_digit="7",
                wheel_root="foo-1.0.dist-info",
                distribution="foo",
            ),
            candidate_decomposition=_decomposition(
                "2",
                (("bar-1.0.dist-info/METADATA", "a", 10),),
                evidence_digit="8",
                wheel_root="bar-1.0.dist-info",
                distribution="bar",
            ),
            question="Did package identity change?",
            created_at="2026-08-04T00:00:00Z",
        )

        dimension = next(
            item for item in result["dimensions"] if item["id"] == "shipped-files"
        )
        self.assertEqual(
            dimension["counts"],
            {"added": 1, "removed": 1, "modified": 0},
        )

    def test_malformed_or_unbound_member_publication_fails_closed(self) -> None:
        malformed = _decomposition(
            "1",
            (("one.py", "a", 10),),
            evidence_digit="7",
        )
        receipt = malformed["receipt"]
        assert isinstance(receipt, dict)
        del receipt["children"]
        with self.assertRaisesRegex(ValueError, "unexpected or missing"):
            build_artifact_comparison(
                baseline_artifact=_artifact("1", size=100),
                candidate_artifact=_artifact("2", size=100),
                baseline_analysis=_analysis("1", "3", version="1", dependencies=()),
                candidate_analysis=_analysis("2", "4", version="1", dependencies=()),
                baseline_decomposition=malformed,
                candidate_decomposition=_decomposition("2", (), evidence_digit="8"),
                question="What changed?",
                created_at="2026-08-04T00:00:00Z",
            )

        unbound = _decomposition("1", (), evidence_digit="7")
        methodology = unbound["methodology"]
        assert isinstance(methodology, dict)
        methodology["sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "not bound"):
            build_artifact_comparison(
                baseline_artifact=_artifact("1", size=100),
                candidate_artifact=_artifact("2", size=100),
                baseline_analysis=_analysis("1", "3", version="1", dependencies=()),
                candidate_analysis=_analysis("2", "4", version="1", dependencies=()),
                baseline_decomposition=unbound,
                candidate_decomposition=_decomposition("2", (), evidence_digit="8"),
                question="What changed?",
                created_at="2026-08-04T00:00:00Z",
            )

    def test_missing_member_receipts_are_explicitly_unavailable(self) -> None:
        result = build_artifact_comparison(
            baseline_artifact=_artifact("1", size=100),
            candidate_artifact=_artifact("2", size=100),
            baseline_analysis=_analysis("1", "3", version="1", dependencies=()),
            candidate_analysis=_analysis("2", "4", version="1", dependencies=()),
            question="Which shipped files changed?",
            created_at="2026-08-04T00:00:00Z",
        )

        dimension = next(
            item for item in result["dimensions"] if item["id"] == "shipped-files"
        )
        self.assertEqual(dimension["change_status"], "not-compared")
        self.assertEqual(dimension["coverage_status"], "unavailable")
        self.assertTrue(any("artifact decompose" in gap for gap in dimension["gaps"]))

    def test_analysis_must_match_the_exact_artifact_digest(self) -> None:
        with self.assertRaisesRegex(ValueError, "not bound"):
            build_artifact_comparison(
                baseline_artifact=_artifact("1", size=100),
                candidate_artifact=_artifact("2", size=100),
                baseline_analysis=_analysis("9", "3", version="1", dependencies=()),
                candidate_analysis=_analysis("2", "4", version="1", dependencies=()),
                question="What changed?",
                created_at="2026-08-04T00:00:00Z",
            )


def _artifact(digit: str, *, size: int) -> dict[str, object]:
    return {
        "id": "entity_" + digit * 64,
        "kind": "artifact",
        "key": "urn:sha256:" + digit * 64,
        "label": f"artifact {digit}",
        "properties": {
            "sha256": digit * 64,
            "format": "zip",
            "architecture": None,
            "size": size,
        },
    }


def _add_wheel_entry_point(analysis: dict, root: str, target: str) -> None:
    ecosystem = analysis["properties"]["ecosystem"]
    manifest_id = "entry-" + root
    ecosystem["manifests"].append(
        {
            "id": manifest_id,
            "path": root + "/entry_points.txt",
            "kind": "python-entry-points",
            "status": "valid",
        }
    )
    ecosystem["entry_points"].append(
        {
            "manifest_id": manifest_id,
            "kind": "python-entry-point",
            "group": "console_scripts",
            "name": "tool",
            "target": target,
        }
    )


def _analysis(
    artifact_digit: str,
    result_digit: str,
    *,
    version: str,
    dependencies: tuple[str, ...],
    symbols: bool = True,
    static_warnings: tuple[str, ...] = (),
    method_revision: str = "1",
) -> dict[str, object]:
    manifest_id = "manifest"
    return {
        "id": "entity_" + result_digit * 64,
        "kind": "analysis",
        "key": "urn:resurgam:analysis:" + result_digit * 64,
        "label": f"analysis {result_digit}",
        "properties": {
            "artifact_sha256": artifact_digit * 64,
            "result_sha256": result_digit * 64,
            "inventory": {
                "schema_version": 1,
                "path": "sha256",
                "sha256": artifact_digit * 64,
                "size": 100,
                "format": "zip",
                "architecture": None,
                "bits": None,
                "byte_order": None,
                "binary_type": None,
                "entry_point": None,
                "executable": False,
                "initial_scope_supported": False,
                "identification": "zip",
                "capabilities": {"symbols": symbols},
            },
            "analyzer_results": [
                {
                    "analyzer_name": "resurgam.native-inventory",
                    "status": "complete",
                    "requested_capabilities": ["artifact.static-inventory"],
                    "completed_capabilities": ["artifact.static-inventory"],
                    "warnings": list(static_warnings),
                }
            ],
            "comparison_methodologies": {
                dimension: _comparison_methodology(dimension, method_revision)
                for dimension in ("composition", "static", "container", "mobile")
            },
            "ecosystem": {
                "selected": True,
                "applicable": True,
                "status": "complete",
                "manifests": [
                    {
                        "id": manifest_id,
                        "path": f"urllib3-{version}.dist-info/METADATA",
                        "kind": "python-wheel-metadata",
                        "status": "valid",
                    }
                ],
                "packages": [
                    {
                        "manifest_id": manifest_id,
                        "ecosystem": "pypi",
                        "canonical_name": "urllib3",
                        "purl": "pkg:pypi/urllib3",
                        "version": version,
                    }
                ],
                "dependencies": [
                    {
                        "manifest_id": manifest_id,
                        "ecosystem": "pypi",
                        "canonical_name": name,
                        "purl": f"pkg:pypi/{name}",
                        "scope": "runtime",
                    }
                    for name in dependencies
                ],
                "locked_packages": [],
                "scripts": [],
                "entry_points": [],
                "technologies": [],
                "truncated": {},
                "warnings": [],
                "stop_reason": None,
            },
            "container": {"selected": False},
            "mobile": {"selected": False},
        },
    }


def _comparison_methodology(
    dimension: str,
    revision: str,
) -> dict[str, object]:
    analyzer = {
        "name": f"resurgam.{dimension}",
        "version": revision,
        "tool_sha256": "a" * 64,
        "limits_sha256": "b" * 64,
    }
    return {
        "sha256": stable_digest(
            {
                "schema_version": "test.comparison-methodology.v1",
                "dimension": dimension,
                "revision": revision,
                "analyzer": analyzer,
            }
        ),
        "analyzers": [analyzer],
    }


def _decomposition(
    artifact_digit: str,
    members: tuple[tuple[str, str, int], ...],
    *,
    evidence_digit: str,
    wheel_root: str | None = None,
    distribution: str = "urllib3",
    status: str = "complete",
    skipped_reason: str | None = None,
    skipped_path: str = "skipped.bin",
    max_path_bytes: int = 4096,
    method_revision: str = "1",
) -> dict[str, object]:
    timeout_seconds = 60.0 if method_revision == "1" else 61.0
    limits = {
        "max_depth": 1,
        "max_entries": 10_000,
        "max_member_bytes": 128 * 1024 * 1024,
        "max_total_bytes": 512 * 1024 * 1024,
        "max_path_bytes": max_path_bytes,
        "max_expansion_ratio": 100.0,
        "timeout_seconds": timeout_seconds,
    }
    analyzer = {
        "name": "archive.structure",
        "version": "1",
        "tool_sha256": None,
        "limits_sha256": stable_digest(limits),
    }
    method = {
        "schema_version": "resurgam.decomposition-comparison-methodology.v1",
        "receipt_schema_version": "resurgam.decomposition.v1",
        "dimension": "shipped-files",
        "analyzer": {"name": "archive.structure", "version": "1"},
        "archive_kind": "zip",
        "limits": limits,
    }
    methodology = {
        "sha256": stable_digest(method),
        "analyzers": [analyzer],
    }
    children = [
        {
            "ordinal": index,
            "member_path": path,
            "depth": 1,
            "declared_size": size,
            "compressed_size": size,
            "artifact": {
                "sha256": digest_digit * 64,
                "size": size,
                "format": "unknown",
                "media_type": "application/octet-stream",
                "architecture": None,
                "identification": {},
            },
        }
        for index, (path, digest_digit, size) in enumerate(members)
    ]
    skipped = (
        [
            {
                "ordinal": len(children),
                "member_path": skipped_path,
                "reason": skipped_reason,
                "declared_size": 1,
            }
        ]
        if skipped_reason is not None
        else []
    )
    return {
        "receipt": {
            "schema_version": "resurgam.decomposition.v1",
            "root_sha256": artifact_digit * 64,
            "analyzer": {"name": "archive.structure", "version": "1"},
            "archive_kind": "zip",
            "status": status,
            "limits": limits,
            "counts": {
                "entries_seen": len(children) + len(skipped),
                "regular_entries_seen": len(children) + len(skipped),
                "children_emitted": len(children),
                "members_skipped": len(skipped),
                "total_emitted_bytes": sum(size for _, _, size in members),
            },
            "children": children,
            "skipped": skipped,
            "warnings": [],
            "stop_reason": None,
        },
        "methodology": methodology,
        "evidence_ids": ["observation_" + evidence_digit * 64],
        "path_normalization": (
            {
                "kind": "python-wheel",
                "distribution": distribution,
                "dist_info_root": wheel_root,
            }
            if wheel_root is not None
            else {"kind": "none"}
        ),
    }


def _static_documents(imports: tuple[str, ...]) -> dict[str, object]:
    return {
        "imports.json": {
            "status": "complete",
            "imports": [{"name": name} for name in imports],
        },
        "exports.json": {"status": "complete", "exports": []},
        "functions.json": {"status": "complete", "functions": []},
    }


def _replace_dependencies(
    analysis: dict[str, object],
    specifiers: tuple[str, ...],
) -> None:
    properties = analysis["properties"]
    assert isinstance(properties, dict)
    ecosystem = properties["ecosystem"]
    assert isinstance(ecosystem, dict)
    ecosystem["dependencies"] = [
        {
            "manifest_id": "manifest",
            "ecosystem": "pypi",
            "canonical_name": "shared",
            "purl": "pkg:pypi/shared",
            "scope": "runtime",
            "specifier": specifier,
            # ``records`` is ordinary source data, not a multiset sentinel.
            "records": {"literal": specifier},
        }
        for specifier in specifiers
    ]


def _container_summary(layer_names: tuple[str, ...]) -> dict[str, object]:
    return {
        "selected": True,
        "applicable": True,
        "status": "complete",
        "layout_version": "1.0.0",
        "images": [
            {
                "id": "image",
                "references": ["example/service:latest"],
                "platform": {
                    "os": "linux",
                    "architecture": "amd64",
                    "variant": None,
                },
                "layers": [
                    {
                        "ordinal": index,
                        "digest": "sha256:" + name * 64,
                        "declared_size": 10,
                    }
                    for index, name in enumerate(layer_names)
                ],
            }
        ],
        "truncated": {},
        "gaps": [],
        "warnings": [],
        "limits_hit": [],
        "stop_reason": None,
    }


if __name__ == "__main__":
    unittest.main()
