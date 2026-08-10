from __future__ import annotations

import copy
import unittest
from unittest import mock

from resurgam._json import stable_digest
from resurgam.intelligence.collectors.http import MAX_SAME_ORIGIN_REDIRECTS
from resurgam.intelligence.collectors.web_surface import (
    MAX_HTTP_CONNECTION_ATTEMPTS,
    MAX_HTTP_REQUESTS,
    MAX_HTTP_RESPONSE_BODY_BYTES_READ_PER_RESPONSE,
    MAX_RESOLVED_ADDRESSES,
    MAX_TLS_CONNECTION_ATTEMPTS,
    MAX_TOTAL_DIRECT_CONNECTION_ATTEMPTS,
    MAX_TOTAL_HTTP_RESPONSE_BODY_BYTES_READ,
    WEB_SURFACE_ACTION_LIMITS,
)
from resurgam.intelligence.model import Subject
from resurgam.intelligence.pivots import (
    INVESTIGATION_ACTION_SCHEMA,
    INVESTIGATION_PLAN_SCHEMA,
    PIVOT_CANDIDATE_SCHEMA,
    InvestigationAction,
    InvestigationPlan,
    PivotCandidate,
    build_investigation_plan,
)

CASE_SLUG = "pivot-review"
GRAPH_SHA256 = "1" * 64
ARTIFACT_SHA256 = "2" * 64
ARTIFACT_ENTITY_ID = "entity_" + "3" * 64
URL_ENTITY_ID = "entity_" + "4" * 64
DOMAIN_ENTITY_ID = "entity_" + "5" * 64
SECOND_ARTIFACT_SHA256 = "6" * 64
SECOND_ARTIFACT_ENTITY_ID = "entity_" + "7" * 64
SECOND_DOMAIN_ENTITY_ID = "entity_" + "8" * 64


def _url_candidate() -> PivotCandidate:
    return PivotCandidate(
        source_artifact_sha256=ARTIFACT_SHA256,
        source_artifact_entity_id=ARTIFACT_ENTITY_ID,
        source_entity_id=URL_ENTITY_ID,
        candidate_kind="url",
        candidate_key="https://api.example.com/v1/status?format=json",
        source_location="static/strings.json#17",
        source_basis="native.string",
    )


def _domain_candidate() -> PivotCandidate:
    return PivotCandidate(
        source_artifact_sha256=ARTIFACT_SHA256,
        source_artifact_entity_id=ARTIFACT_ENTITY_ID,
        source_entity_id=DOMAIN_ENTITY_ID,
        candidate_kind="domain",
        candidate_key="api.example.com",
        source_location="manifest/config.json#api_host",
        source_basis="manifest.value",
    )


def _second_domain_candidate() -> PivotCandidate:
    return PivotCandidate(
        source_artifact_sha256=SECOND_ARTIFACT_SHA256,
        source_artifact_entity_id=SECOND_ARTIFACT_ENTITY_ID,
        source_entity_id=SECOND_DOMAIN_ENTITY_ID,
        candidate_kind="domain",
        candidate_key="files.example.net",
        source_location="mobile/Info.plist#UpdateHost",
        source_basis="mobile.metadata",
    )


def _resign_capability_call(action_record: dict[str, object]) -> None:
    call = action_record["capability_call"]
    assert isinstance(call, dict)
    unsigned = {key: value for key, value in call.items() if key != "execution_sha256"}
    call["execution_sha256"] = stable_digest(unsigned)
    action_record["capability_call_sha256"] = stable_digest(call)


class PivotCandidateTests(unittest.TestCase):
    def test_candidate_is_versioned_digest_bound_and_round_trips(self) -> None:
        candidate = _url_candidate()
        record = candidate.to_dict()

        self.assertEqual(record["schema_version"], PIVOT_CANDIDATE_SCHEMA)
        self.assertEqual(candidate.domain, "api.example.com")
        self.assertRegex(candidate.digest, r"^[0-9a-f]{64}$")
        self.assertEqual(PivotCandidate.from_dict(record), candidate)
        self.assertEqual(PivotCandidate.from_dict(record).digest, candidate.digest)

        malformed = {**record, "unexpected": True}
        with self.assertRaisesRegex(ValueError, "unexpected unexpected"):
            PivotCandidate.from_dict(malformed)

    def test_candidate_requires_canonical_bounded_supported_values(self) -> None:
        values = _url_candidate().to_dict()
        values.pop("schema_version")

        for field, value, message in (
            ("candidate_key", "HTTPS://API.EXAMPLE.COM/v1", "already be canonical"),
            ("candidate_key", "https://user:secret@example.com/", "credentials"),
            ("source_basis", "Ghidra string", "lowercase dotted identifier"),
            ("source_location", "x" * 4_097, "exceeds 4096"),
        ):
            with self.subTest(field=field, value=str(value)[:30]):
                candidate_values = {**values, field: value}
                with self.assertRaisesRegex(ValueError, message):
                    PivotCandidate(**candidate_values)

        with self.assertRaisesRegex(ValueError, "fully qualified"):
            PivotCandidate(
                **{
                    **values,
                    "candidate_kind": "domain",
                    "candidate_key": "localhost",
                }
            )
        with self.assertRaisesRegex(ValueError, "not an IP"):
            PivotCandidate(
                **{
                    **values,
                    "candidate_kind": "url",
                    "candidate_key": "https://203.0.113.8/",
                }
            )


class InvestigationPlanningTests(unittest.TestCase):
    def test_planner_is_deterministic_deduplicated_and_network_free(self) -> None:
        candidates = (
            _second_domain_candidate(),
            _domain_candidate(),
            _url_candidate(),
            _url_candidate(),
        )
        with (
            mock.patch(
                "socket.getaddrinfo",
                side_effect=AssertionError("planner attempted DNS"),
            ),
            mock.patch(
                "urllib.request.OpenerDirector.open",
                side_effect=AssertionError("planner attempted HTTP"),
            ),
        ):
            first = build_investigation_plan(
                case_slug=CASE_SLUG,
                graph_sha256=GRAPH_SHA256,
                candidates=candidates,
            )
            second = build_investigation_plan(
                case_slug=CASE_SLUG,
                graph_sha256=GRAPH_SHA256,
                candidates=reversed(candidates),
            )

        self.assertEqual(first, second)
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(len(first.candidate_sha256s), 3)
        self.assertEqual(
            [
                (action.ordinal, action.target_key, action.collector)
                for action in first.actions
            ],
            [
                (0, "api.example.com", "dns"),
                (1, "api.example.com", "web-surface"),
                (2, "files.example.net", "dns"),
                (3, "files.example.net", "web-surface"),
            ],
        )
        api_dns, api_web = first.actions[:2]
        self.assertTrue(api_dns.approval_required)
        self.assertEqual(api_dns.capability, "dns.resolve-addresses")
        self.assertEqual(api_dns.mode, "passive")
        self.assertEqual(api_dns.risk_class, "resolver-query")
        self.assertEqual(api_dns.scope["contact"], "system-resolver")
        self.assertTrue(api_web.approval_required)
        self.assertEqual(api_web.capability, "web.https-root")
        self.assertEqual(api_web.risk_class, "direct-target")
        self.assertEqual(api_web.scope["contact"], "direct-target")
        self.assertEqual(
            api_web.scope["canonical_url"],
            "https://api.example.com/v1/status?format=json",
        )
        self.assertEqual(api_web.source_entity_id, URL_ENTITY_ID)
        self.assertTrue(first.approval_required)
        self.assertEqual(first.collectors, ("dns", "web-surface"))

    def test_selected_collectors_are_validated_deduplicated_and_canonical(self) -> None:
        candidates = (_url_candidate(), _second_domain_candidate())
        dns_only = build_investigation_plan(
            case_slug=CASE_SLUG,
            graph_sha256=GRAPH_SHA256,
            candidates=candidates,
            collectors=("dns",),
        )
        reordered = build_investigation_plan(
            case_slug=CASE_SLUG,
            graph_sha256=GRAPH_SHA256,
            candidates=candidates,
            collectors=("web-surface", "dns", "web-surface"),
        )

        self.assertEqual(dns_only.collectors, ("dns",))
        self.assertEqual(
            [action.collector for action in dns_only.actions],
            ["dns", "dns"],
        )
        self.assertTrue(dns_only.approval_required)
        self.assertEqual(reordered.collectors, ("dns", "web-surface"))
        self.assertEqual(
            [action.collector for action in reordered.actions],
            ["dns", "web-surface", "dns", "web-surface"],
        )
        self.assertNotEqual(dns_only.digest, reordered.digest)
        with self.assertRaisesRegex(ValueError, "only dns and web-surface"):
            build_investigation_plan(
                case_slug=CASE_SLUG,
                graph_sha256=GRAPH_SHA256,
                candidates=candidates,
                collectors=("nmap",),
            )
        with self.assertRaisesRegex(TypeError, "iterable"):
            build_investigation_plan(
                case_slug=CASE_SLUG,
                graph_sha256=GRAPH_SHA256,
                candidates=candidates,
                collectors="dns",  # type: ignore[arg-type]
            )

    def test_already_present_pairs_are_omitted_and_ordinals_rebuilt(self) -> None:
        plan = build_investigation_plan(
            case_slug=CASE_SLUG,
            graph_sha256=GRAPH_SHA256,
            candidates=(_url_candidate(), _second_domain_candidate()),
            already_present=(
                ("api.example.com", "dns"),
                ("files.example.net", "web-surface"),
            ),
        )

        self.assertEqual(
            [(item.ordinal, item.target_key, item.collector) for item in plan.actions],
            [
                (0, "api.example.com", "web-surface"),
                (1, "files.example.net", "dns"),
            ],
        )
        with self.assertRaisesRegex(ValueError, "already be canonical"):
            build_investigation_plan(
                case_slug=CASE_SLUG,
                graph_sha256=GRAPH_SHA256,
                candidates=(_url_candidate(),),
                already_present=(("API.EXAMPLE.COM", "dns"),),
            )
        with self.assertRaisesRegex(ValueError, "dns or web-surface"):
            build_investigation_plan(
                case_slug=CASE_SLUG,
                graph_sha256=GRAPH_SHA256,
                candidates=(_url_candidate(),),
                already_present=(("api.example.com", "nmap"),),
            )

    def test_action_is_strict_frozen_and_digest_bound(self) -> None:
        action = build_investigation_plan(
            case_slug=CASE_SLUG,
            graph_sha256=GRAPH_SHA256,
            candidates=(_url_candidate(),),
        ).actions[0]
        record = action.to_dict()

        self.assertEqual(record["schema_version"], INVESTIGATION_ACTION_SCHEMA)
        self.assertEqual(InvestigationAction.from_dict(record), action)
        self.assertEqual(InvestigationAction.from_dict(record).digest, action.digest)
        with self.assertRaises(TypeError):
            action.scope["contact"] = "changed"  # type: ignore[index]

        mismatched = {**record, "capability": "web.https-root"}
        with self.assertRaisesRegex(ValueError, "capability does not match"):
            InvestigationAction.from_dict(mismatched)
        weakened = copy.deepcopy(record)
        weakened["approval_required"] = False
        with self.assertRaisesRegex(ValueError, "collector risk"):
            InvestigationAction.from_dict(weakened)
        wrong_risk = copy.deepcopy(record)
        wrong_risk["risk_class"] = "direct-target-contact"
        with self.assertRaisesRegex(ValueError, "risk_class does not match"):
            InvestigationAction.from_dict(wrong_risk)
        wrong_limits = copy.deepcopy(record)
        wrong_limits["limits"]["lookups"] = 2
        with self.assertRaisesRegex(ValueError, "limits do not match"):
            InvestigationAction.from_dict(wrong_limits)
        unsafe = copy.deepcopy(record)
        unsafe["limits"]["command"] = ["sh", "-c", "id"]
        with self.assertRaisesRegex(ValueError, "executable or path field"):
            InvestigationAction.from_dict(unsafe)

    def test_capability_call_contract_rejects_resigned_field_tampering(self) -> None:
        action = build_investigation_plan(
            case_slug=CASE_SLUG,
            graph_sha256=GRAPH_SHA256,
            candidates=(_url_candidate(),),
        ).actions[0]
        record = action.to_dict()
        self.assertEqual(record["capability_call_sha256"], action.call_sha256)
        self.assertEqual(record["capability_call"], action.capability_call.to_dict())
        self.assertIn("api.example.com", action.command)

        mutations: tuple[tuple[str, object], ...] = (
            ("tool_version", "2"),
            ("mode", "active"),
            ("risk_class", "third-party-api"),
            ("command", "resurgam collect domain other.example --case pivot-review"),
        )
        for field, value in mutations:
            with self.subTest(field=field):
                altered = copy.deepcopy(record)
                call = altered["capability_call"]
                assert isinstance(call, dict)
                call[field] = value
                _resign_capability_call(altered)
                with self.assertRaisesRegex(ValueError, "does not match"):
                    InvestigationAction.from_dict(altered)

        altered_target = copy.deepcopy(record)
        target_call = altered_target["capability_call"]
        assert isinstance(target_call, dict)
        target_call["subject_key"] = "other.example.com"
        target_call["subject_id"] = Subject("domain", "other.example.com").id
        _resign_capability_call(altered_target)
        with self.assertRaisesRegex(ValueError, "does not match"):
            InvestigationAction.from_dict(altered_target)

        for nested_field in ("limits", "scope"):
            with self.subTest(nested_field=nested_field):
                altered = copy.deepcopy(record)
                call = altered["capability_call"]
                assert isinstance(call, dict)
                nested = call[nested_field]
                assert isinstance(nested, dict)
                nested["target"] = "other.example.com"
                _resign_capability_call(altered)
                with self.assertRaisesRegex(ValueError, "does not match"):
                    InvestigationAction.from_dict(altered)

        altered_fingerprint = copy.deepcopy(record)
        altered_fingerprint["capability_call_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "digest does not match"):
            InvestigationAction.from_dict(altered_fingerprint)

    def test_web_action_limits_are_contact_complete_and_type_strict(self) -> None:
        action = build_investigation_plan(
            case_slug=CASE_SLUG,
            graph_sha256=GRAPH_SHA256,
            candidates=(_url_candidate(),),
            collectors=("web-surface",),
        ).actions[0]
        limits = action.to_dict()["limits"]

        self.assertEqual(limits, dict(WEB_SURFACE_ACTION_LIMITS))
        self.assertEqual(limits["initial_https_root_requests"], 1)
        self.assertEqual(
            limits["max_same_origin_redirects"],
            MAX_SAME_ORIGIN_REDIRECTS,
        )
        self.assertEqual(
            limits["max_http_requests"],
            MAX_HTTP_REQUESTS,
        )
        self.assertEqual(limits["dns_resolution_calls"], 1)
        self.assertIsNone(limits["dns_resolution_wall_clock_timeout_seconds"])
        self.assertEqual(limits["tls_probe_operations"], 1)
        self.assertEqual(
            limits["max_resolved_addresses"],
            MAX_RESOLVED_ADDRESSES,
        )
        self.assertEqual(
            limits["max_tls_connection_attempts"],
            MAX_TLS_CONNECTION_ATTEMPTS,
        )
        self.assertEqual(
            limits["max_http_connection_attempts"],
            MAX_HTTP_CONNECTION_ATTEMPTS,
        )
        self.assertEqual(
            limits["max_total_direct_connection_attempts"],
            MAX_TOTAL_DIRECT_CONNECTION_ATTEMPTS,
        )
        self.assertEqual(
            limits["max_http_response_body_bytes_read_per_response"],
            MAX_HTTP_RESPONSE_BODY_BYTES_READ_PER_RESPONSE,
        )
        self.assertEqual(
            limits["max_total_http_response_body_bytes_read"],
            MAX_TOTAL_HTTP_RESPONSE_BODY_BYTES_READ,
        )
        self.assertEqual(limits["tls_per_io_timeout_ceiling_seconds"], 10.0)
        self.assertIsNone(limits["tls_phase_wall_clock_timeout_seconds"])
        self.assertEqual(limits["http_per_io_timeout_seconds"], 10.0)
        self.assertIsNone(limits["http_action_wall_clock_timeout_seconds"])
        self.assertIsNone(limits["action_wall_clock_timeout_seconds"])

        noncanonical = action.to_dict()
        noncanonical["limits"]["http_per_io_timeout_seconds"] = 10
        with self.assertRaisesRegex(ValueError, "limits do not match"):
            InvestigationAction.from_dict(noncanonical)

    def test_plan_round_trip_rejects_tampering_and_invalid_order(self) -> None:
        plan = build_investigation_plan(
            case_slug=CASE_SLUG,
            graph_sha256=GRAPH_SHA256,
            candidates=(_url_candidate(), _second_domain_candidate()),
        )
        record = plan.to_dict()

        self.assertEqual(record["schema_version"], INVESTIGATION_PLAN_SCHEMA)
        decoded = InvestigationPlan.from_dict(record)
        self.assertEqual(decoded, plan)
        self.assertEqual(decoded.digest, plan.digest)

        tampered = copy.deepcopy(record)
        tampered["actions"][0]["action"]["target_key"] = "other.example.com"
        with self.assertRaisesRegex(ValueError, "does not derive"):
            InvestigationPlan.from_dict(tampered)
        digest_tampered = copy.deepcopy(record)
        digest_tampered["actions"][0]["action_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "digest does not match"):
            InvestigationPlan.from_dict(digest_tampered)

        with self.assertRaisesRegex(ValueError, "contiguous ordered ordinals"):
            InvestigationPlan(
                case_slug=CASE_SLUG,
                graph_sha256=GRAPH_SHA256,
                candidate_sha256s=plan.candidate_sha256s,
                collectors=plan.collectors,
                actions=(plan.actions[1], plan.actions[0], *plan.actions[2:]),
            )

    def test_plan_rejects_actions_from_another_snapshot_or_candidate_set(self) -> None:
        plan = build_investigation_plan(
            case_slug=CASE_SLUG,
            graph_sha256=GRAPH_SHA256,
            candidates=(_url_candidate(),),
        )
        action_record = plan.actions[0].to_dict()
        action_record["graph_sha256"] = "9" * 64
        foreign = InvestigationAction.from_dict(action_record)
        with self.assertRaisesRegex(ValueError, "plan graph snapshot"):
            InvestigationPlan(
                case_slug=CASE_SLUG,
                graph_sha256=GRAPH_SHA256,
                candidate_sha256s=plan.candidate_sha256s,
                collectors=plan.collectors,
                actions=(foreign,),
            )
        with self.assertRaisesRegex(ValueError, "present in the plan"):
            InvestigationPlan(
                case_slug=CASE_SLUG,
                graph_sha256=GRAPH_SHA256,
                candidate_sha256s=("f" * 64,),
                collectors=plan.collectors,
                actions=(plan.actions[0],),
            )

    def test_fully_satisfied_or_empty_input_produces_a_valid_noop_plan(self) -> None:
        candidate = _url_candidate()
        satisfied = build_investigation_plan(
            case_slug=CASE_SLUG,
            graph_sha256=GRAPH_SHA256,
            candidates=(candidate,),
            already_present=(
                ("api.example.com", "dns"),
                ("api.example.com", "web-surface"),
            ),
        )
        empty = build_investigation_plan(
            case_slug=CASE_SLUG,
            graph_sha256=GRAPH_SHA256,
            candidates=(),
        )

        self.assertEqual(satisfied.actions, ())
        self.assertEqual(satisfied.candidate_sha256s, (candidate.digest,))
        self.assertFalse(satisfied.approval_required)
        self.assertEqual(InvestigationPlan.from_dict(satisfied.to_dict()), satisfied)
        self.assertEqual(empty.actions, ())
        self.assertEqual(empty.candidate_sha256s, ())

        no_collectors = build_investigation_plan(
            case_slug=CASE_SLUG,
            graph_sha256=GRAPH_SHA256,
            candidates=(candidate,),
            collectors=(),
        )
        self.assertEqual(no_collectors.collectors, ())
        self.assertEqual(no_collectors.actions, ())
        self.assertNotEqual(no_collectors.digest, satisfied.digest)


if __name__ == "__main__":
    unittest.main()
