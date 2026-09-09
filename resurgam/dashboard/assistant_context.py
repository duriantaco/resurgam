"""Explicit page adapters for bounded assistant context.

The browser supplies identifiers, never content or paths. Each adapter resolves
those identifiers through the same verified repository/document readers used by
the visible page and declares exactly which projection may leave the machine.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Callable, Mapping

from resurgam._json import canonical_json
from resurgam.assistant import AssistantSource
from resurgam.dashboard.ghidra_documents import GhidraDocuments
from resurgam.dashboard.repository import (
    DashboardQueryError,
    DashboardRepository,
    PageRequest,
)


ASSISTANT_VIEWS = frozenset(
    {
        "review",
        "integrations",
        "findings",
        "code",
        "next-steps",
        "changes",
        "relationships",
        "software",
        "evidence",
    }
)
MAX_CONTEXT_SELECTION_TEXT = 512
# Selected review/software record previews use at most 160 KiB across the artifact,
# analyses, three inventory lists, and gaps. Source wrappers and scope notes fit
# below the provider's 192 KiB serialized UTF-8 context limit.
MAX_SELECTED_ARTIFACT_BYTES = 16 * 1024
MAX_SELECTED_ANALYSIS_BYTES = 32 * 1024


@dataclass(frozen=True, slots=True)
class AssistantContextBundle:
    title: str
    question: str
    context_label: str
    suggested_questions: tuple[str, ...]
    sources: tuple[AssistantSource, ...]

    def public_record(self) -> dict[str, object]:
        return {
            "schema_version": "resurgam.assistant.context.v1",
            "title": self.title,
            "question": self.question,
            "context_label": self.context_label,
            "suggested_questions": list(self.suggested_questions),
            "sources": [source.citation_record() for source in self.sources],
        }


def parse_context_descriptor(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise DashboardQueryError(
            "invalid_assistant_context",
            "assistant context must be an object",
        )
    allowed = {"view", "artifact_id", "analysis_id", "function_id"}
    if not set(value) <= allowed:
        raise DashboardQueryError(
            "invalid_assistant_context",
            "assistant context contains unsupported fields",
        )
    view = value.get("view")
    if not isinstance(view, str) or view not in ASSISTANT_VIEWS:
        raise DashboardQueryError(
            "invalid_assistant_context",
            "assistant view is unsupported",
        )
    result = {"view": view}
    for name in ("artifact_id", "analysis_id", "function_id"):
        selected = value.get(name)
        if selected is None:
            continue
        if (
            not isinstance(selected, str)
            or not selected
            or len(selected) > MAX_CONTEXT_SELECTION_TEXT
        ):
            raise DashboardQueryError(
                "invalid_assistant_context",
                f"assistant {name} is invalid",
            )
        result[name] = selected
    artifact_id = result.get("artifact_id")
    if artifact_id is not None and (
        not re.fullmatch(r"entity_[a-f0-9]{64}", artifact_id)
        or view not in {"review", "software", "code", "integrations"}
    ):
        raise DashboardQueryError(
            "invalid_assistant_context",
            "software selection is invalid for this view",
        )
    if ("analysis_id" in result) != ("function_id" in result):
        raise DashboardQueryError(
            "invalid_assistant_context",
            "code context requires both analysis_id and function_id",
        )
    if view != "code" and ("analysis_id" in result or "function_id" in result):
        raise DashboardQueryError(
            "invalid_assistant_context",
            "function selection is valid only for the code view",
        )
    return result


def build_assistant_context(
    repository: DashboardRepository,
    descriptor: Mapping[str, str],
    *,
    ghidra_documents: Callable[[str], GhidraDocuments],
) -> AssistantContextBundle:
    """Resolve one typed page descriptor to explicit, citable projections."""

    selected = parse_context_descriptor(descriptor)
    view = selected["view"]
    sources = _Sources()
    if view == "integrations":
        artifact_id = selected.get("artifact_id")
        if artifact_id is None:
            raise DashboardQueryError(
                "assistant_software_unavailable",
                "Select software before asking about its components.",
            )
        data = _artifact_integrations(repository, artifact_id)
        locator = {"view": "integrations", "artifact_id": artifact_id}
        sources.add("software", "Selected software", locator, data["artifact"])
        _add_inventory_sources(sources, artifact_id, data)
        return _bundle(
            sources,
            title="Ask about components and capabilities",
            question="What does the selected software contain, which sources support that, "
            "and which conclusions remain unverified?",
            label=str(data["artifact"]["label"]),
            suggestions=(
                "Explain the components in plain language.",
                "What do the reported capabilities mean?",
                "Which facts are imported assertions and what is still unknown?",
            ),
        )
    if "artifact_id" in selected:
        artifact = _selected_artifact(repository, selected["artifact_id"])
        sources.add(
            "software",
            "Selected software",
            {"view": "software", "artifact_id": selected["artifact_id"]},
            _artifact_preview(artifact) if view != "code" else artifact,
        )
        if view == "code" and "function_id" in selected:
            return _code_context(
                repository,
                selected,
                sources,
                ghidra_documents,
                expected_artifact=artifact,
            )
        return _software_context(
            repository,
            selected["artifact_id"],
            artifact,
            sources,
            include_inventory=view in {"review", "software"},
        )

    summary = repository.case()
    sources.add(
        "review-summary",
        "Review inventory and bounded coverage",
        {"view": "review"},
        summary,
    )

    if view == "review":
        sources.add(
            "findings",
            "Assessed findings requiring analyst disposition",
            {"view": "findings"},
            repository.findings(PageRequest(limit=40)),
        )
        sources.add(
            "software",
            "Supplied software artifacts",
            {"view": "software"},
            repository.artifacts(PageRequest(limit=20)),
        )
        sources.add(
            "analyses",
            "Completed analysis publications",
            {"view": "software"},
            repository.analyses(PageRequest(limit=40)),
        )
        return AssistantContextBundle(
            title="Ask about this software review",
            question=(
                "What software was examined, what currently needs attention, "
                "and where should the analyst start?"
            ),
            context_label="Review summary",
            suggested_questions=(
                "What are the most important findings to verify first?",
                "What has actually been established versus merely suggested?",
                "Which missing analysis would reduce the most uncertainty?",
            ),
            sources=sources.finish(),
        )

    if view == "findings":
        sources.add(
            "findings",
            "Assessed findings and their exact evidence identifiers",
            {"view": "findings"},
            repository.findings(PageRequest(limit=100)),
        )
        sources.add(
            "evidence",
            "Observation provenance cited by findings",
            {"view": "evidence"},
            repository.observations(PageRequest(limit=100)),
        )
        return _bundle(
            sources,
            title="Ask about assessed findings",
            question=(
                "Which claims require review, what evidence supports them, and "
                "what remains uncertain?"
            ),
            label="Findings",
            suggestions=(
                "Explain the highest-severity unresolved finding.",
                "Which findings have weak or incomplete evidence?",
                "What should I inspect in Ghidra to verify these claims?",
            ),
        )

    if view == "code":
        return _code_context(repository, selected, sources, ghidra_documents)

    if view == "next-steps":
        sources.add(
            "next-steps",
            "Deterministic coverage gaps and bounded next actions",
            {"view": "next-steps"},
            repository.investigation(),
        )
        return _bundle(
            sources,
            title="Ask about the next safe step",
            question=(
                "Which review questions remain unanswered, why are they open, "
                "and which bounded analysis should happen next?"
            ),
            label="Next steps",
            suggestions=(
                "What is the highest-value unanswered question?",
                "Which next action is offline and lowest risk?",
                "What cannot be answered with the current evidence?",
            ),
        )

    if view == "changes":
        sources.add(
            "changes",
            "Verified release comparison records",
            {"view": "changes"},
            repository.comparisons(PageRequest(limit=10)),
        )
        return _bundle(
            sources,
            title="Ask what changed",
            question=(
                "What observable software behavior or structure changed between "
                "the compared artifacts, and how strong is that conclusion?"
            ),
            label="Release changes",
            suggestions=(
                "Summarize the material changes and their evidence.",
                "Which comparisons are inconclusive?",
                "What changed that deserves code-level inspection?",
            ),
        )

    if view == "relationships":
        sources.add(
            "relationships",
            "Bounded software relationship graph",
            {"view": "relationships"},
            repository.graph(PageRequest(limit=200), depth=0),
        )
        return _bundle(
            sources,
            title="Ask about software relationships",
            question=(
                "How are the observed software subjects connected, and which "
                "connections are directly evidenced?"
            ),
            label="Relationships",
            suggestions=(
                "Explain the important relationship chains.",
                "Which relationships are evidence-backed versus contextual?",
                "Where are there disconnected or unexplained subjects?",
            ),
        )

    if view == "software":
        sources.add(
            "software",
            "Supplied artifacts and recovered software identity",
            {"view": "software"},
            repository.artifacts(PageRequest(limit=40)),
        )
        sources.add(
            "analyses",
            "Analysis tools, status, coverage, and publications",
            {"view": "software"},
            repository.analyses(PageRequest(limit=80)),
        )
        return _bundle(
            sources,
            title="Ask about the analyzed software",
            question=(
                "What artifact was supplied, which analyses completed, and what "
                "did those tools actually cover?"
            ),
            label="Software and analyses",
            suggestions=(
                "What exactly was analyzed?",
                "Which analyzers completed and which had gaps?",
                "Is native Ghidra code evidence available?",
            ),
        )

    sources.add(
        "evidence",
        "Timestamped observations and their provenance",
        {"view": "evidence"},
        repository.observations(PageRequest(limit=100)),
    )
    sources.add(
        "tool-runs",
        "Analyzer execution receipts",
        {"view": "evidence"},
        repository.tool_runs(PageRequest(limit=100)),
    )
    return _bundle(
        sources,
        title="Ask about the evidence",
        question=(
            "Which observations support the review, where did they come from, "
            "and what do they not prove?"
        ),
        label="Evidence and provenance",
        suggestions=(
            "Which evidence directly supports a finding?",
            "Explain the provenance of the current observations.",
            "What conclusions would overstate this evidence?",
        ),
    )


def _inventory_preview(
    items: list, *, limit: int, byte_budget: int = 32 * 1024
) -> list:
    """Keep whole source rows within the assistant's serialized context bound."""

    preview = []
    used = 2
    for item in items[:limit]:
        size = len(canonical_json(item).encode("utf-8")) + 1
        if used + size > byte_budget:
            break
        preview.append(item)
        used += size
    return preview


def _artifact_integrations(repository: DashboardRepository, artifact_id: str) -> dict:
    from resurgam.dashboard.integrations import get_artifact_integrations
    from resurgam.intelligence.case import CaseStore

    with CaseStore.open(repository.workspace, repository.case_slug) as case:
        return get_artifact_integrations(case, artifact_id)


def _add_inventory_sources(
    sources: "_Sources", artifact_id: str, data: Mapping
) -> None:
    locator = {"view": "integrations", "artifact_id": artifact_id}
    for kind, limit in (("components", 80), ("capabilities", 50), ("reports", 20)):
        items = data[kind]
        preview = _inventory_preview(items, limit=limit)
        sources.add(
            kind,
            f"Selected software {kind}",
            locator,
            {
                "items": preview,
                "count": data["counts"][kind],
                "truncated": data["truncated"][kind] or len(items) > len(preview),
                "scope": "Imported reports are supplied assertions. A matching file digest "
                "does not authenticate the report or verify runtime behavior. "
                "No records does not establish that the file has no components or capabilities.",
            },
        )
    gaps = _inventory_preview(data["gaps"], limit=128, byte_budget=16 * 1024)
    sources.add(
        "coverage",
        "Inventory coverage and missing information",
        locator,
        {
            "items": gaps,
            "truncated": len(gaps) < len(data["gaps"]),
            "scope": "The page and original reports may contain additional coverage details.",
        },
    )


def _artifact_preview(artifact: Mapping) -> Mapping:
    """Retain complete identity fields while omitting oversized attached details."""

    if len(canonical_json(artifact).encode("utf-8")) <= MAX_SELECTED_ARTIFACT_BYTES:
        return artifact
    preview = {"assistant_truncated": True}
    omitted = []
    for key, value in artifact.items():
        candidate = {**preview, key: value}
        if (
            len(canonical_json(candidate).encode("utf-8"))
            > MAX_SELECTED_ARTIFACT_BYTES - 1024
        ):
            omitted.append(key)
        else:
            preview[key] = value
    preview["assistant_omitted_fields"] = omitted
    return preview


def _selected_artifact(repository: DashboardRepository, artifact_id: str) -> Mapping:
    cursor = None
    seen = set()
    for _ in range(20):
        page = repository.artifacts(PageRequest(limit=100, cursor=cursor))
        for item in page["items"]:
            if item["id"] == artifact_id:
                return item
        cursor = page["page"]["next_cursor"]
        if cursor is None or cursor in seen:
            break
        seen.add(cursor)
    raise DashboardQueryError(
        "assistant_software_unavailable",
        "selected software is not available in this case's bounded inventory",
        status=404,
    )


def _software_context(
    repository: DashboardRepository,
    artifact_id: str,
    artifact: Mapping,
    sources: "_Sources",
    *,
    include_inventory: bool = False,
) -> AssistantContextBundle:
    cursor = None
    seen = set()
    analyses = []
    truncated = False
    for _ in range(20):
        page = repository.analyses(PageRequest(limit=100, cursor=cursor))
        for item in page["items"]:
            linked_id = item.get("artifact_id")
            digest = item.get("artifact_sha256")
            if linked_id is not None and linked_id != artifact_id:
                continue
            if digest is not None and digest != artifact.get("sha256"):
                continue
            if linked_id != artifact_id and not (
                digest is not None and digest == artifact.get("sha256")
            ):
                continue
            if len(analyses) == 20:
                truncated = True
                break
            analyses.append(item)
        cursor = page["page"]["next_cursor"]
        if truncated or cursor is None or cursor in seen:
            truncated = truncated or cursor is not None
            break
        seen.add(cursor)
    else:
        truncated = True
    preview = (
        _inventory_preview(analyses, limit=20, byte_budget=MAX_SELECTED_ANALYSIS_BYTES)
        if include_inventory
        else analyses
    )
    sources.add(
        "analyses",
        "Saved analyses belonging to the selected software",
        {"view": "software", "artifact_id": artifact_id},
        {
            "items": preview,
            "count": len(analyses),
            "count_is_lower_bound": truncated,
            "truncated": truncated or len(preview) < len(analyses),
            "scope": "Only analyses bound to the selected software are included. "
            "The assistant may omit complete analysis records to fit its context bound. "
            "An empty preview with a nonzero count does not mean no analysis was saved. "
            "Case-wide findings are available on the Findings page. "
            "No saved analysis does not mean the software is safe. "
            "Static metadata does not prove runtime behavior.",
        },
    )
    if include_inventory:
        _add_inventory_sources(
            sources, artifact_id, _artifact_integrations(repository, artifact_id)
        )
    return _bundle(
        sources,
        title="Ask about the selected software",
        question=(
            "Explain what this file is, what its saved analyses and component or "
            "capability reports establish, and what remains unknown, in plain language."
            if include_inventory
            else "Explain what this file is, what its saved analysis establishes, "
            "and what remains unknown, in plain language."
        ),
        label=str(artifact.get("label") or "Selected software"),
        suggestions=(
            "What is this file and how is it normally used?",
            "What did the analysis actually establish?",
            "What should I review next and why?",
        ),
    )


def _code_context(
    repository: DashboardRepository,
    descriptor: Mapping[str, str],
    sources: "_Sources",
    ghidra_documents: Callable[[str], GhidraDocuments],
    *,
    expected_artifact: Mapping | None = None,
) -> AssistantContextBundle:
    analysis_id = descriptor.get("analysis_id")
    function_id = descriptor.get("function_id")
    if analysis_id is None or function_id is None:
        sources.add(
            "analyses",
            "Verified analyses with native code publications",
            {"view": "software"},
            repository.analyses(PageRequest(limit=80)),
        )
        return _bundle(
            sources,
            title="Ask about code evidence",
            question=(
                "Which verified native-code publication should be inspected and "
                "what question should that inspection answer?"
            ),
            label="Code evidence",
            suggestions=(
                "Which Ghidra analysis is available?",
                "What should I inspect first in Ghidra?",
                "What can code evidence establish here?",
            ),
        )

    reader = ghidra_documents(analysis_id)
    publication = reader.function_publication(function_id)
    joined = repository.code_evidence_context(publication)
    if expected_artifact is not None and (
        not expected_artifact.get("sha256")
        or joined.get("artifact_sha256") != expected_artifact["sha256"]
    ):
        raise DashboardQueryError(
            "assistant_software_mismatch",
            "the selected code publication does not belong to the selected software",
            status=409,
        )
    decompilation = reader.decompilation(function_id)
    code = decompilation.get("code")
    if isinstance(code, str) and len(code) > 24_000:
        decompilation = dict(decompilation)
        decompilation["code"] = code[:24_000]
        decompilation["assistant_truncated"] = True
    listing = reader.disassembly(function_id, offset=0, limit=80)
    flow = reader.control_flow(function_id, offset=0, limit=80)
    function = publication.get("function")
    if not isinstance(function, Mapping):
        raise DashboardQueryError(
            "ghidra_context_unavailable",
            "verified function identity is unavailable",
            status=409,
        )
    name = function.get("name")
    entry = function.get("entry")
    if not isinstance(name, str) or not isinstance(entry, str):
        raise DashboardQueryError(
            "ghidra_context_unavailable",
            "verified function identity is unavailable",
            status=409,
        )
    locator = {
        "view": "code",
        "analysis_id": analysis_id,
        "function_id": function_id,
        "address": entry,
    }
    if "artifact_id" in descriptor:
        locator["artifact_id"] = descriptor["artifact_id"]
    sources.add("ghidra-function", f"Function {name} at {entry}", locator, function)
    sources.add(
        "ghidra-decompilation",
        f"Verified Ghidra decompilation of {name}",
        locator,
        decompilation,
    )
    sources.add(
        "ghidra-listing",
        f"First 80 verified instructions in {name}",
        locator,
        listing,
    )
    sources.add(
        "ghidra-control-flow",
        f"First 80 verified control-flow blocks in {name}",
        locator,
        flow,
    )
    sources.add(
        "resurgam-code-context",
        f"Resurgam findings and evidence linked exactly to {name}",
        locator,
        joined,
    )
    return _bundle(
        sources,
        title=f"Ask about {name}",
        question=(
            f"What does {name} at {entry} appear to do, which Resurgam findings "
            "touch it, and what evidence supports those links?"
        ),
        label=f"{name} · {entry}",
        suggestions=(
            "Explain this function in plain language.",
            "Why is this function connected to a finding?",
            "Which calls or branches should I inspect next in Ghidra?",
        ),
    )


def _bundle(
    sources: "_Sources",
    *,
    title: str,
    question: str,
    label: str,
    suggestions: tuple[str, str, str],
) -> AssistantContextBundle:
    return AssistantContextBundle(
        title=title,
        question=question,
        context_label=label,
        suggested_questions=suggestions,
        sources=sources.finish(),
    )


class _Sources:
    def __init__(self) -> None:
        self._values: list[AssistantSource] = []

    def add(
        self,
        kind: str,
        label: str,
        locator: Mapping[str, str],
        content: object,
    ) -> None:
        self._values.append(
            AssistantSource(
                identifier=f"S{len(self._values) + 1}",
                kind=kind,
                label=label,
                locator=locator,
                content=content,
            )
        )

    def finish(self) -> tuple[AssistantSource, ...]:
        return tuple(self._values)


__all__ = [
    "ASSISTANT_VIEWS",
    "AssistantContextBundle",
    "build_assistant_context",
    "parse_context_descriptor",
]
