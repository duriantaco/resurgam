"""Deterministic, execution-free analyser capability routing."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from resurgam.intelligence.analyzers.base import (
    AnalysisPlan,
    AnalysisRequest,
    AnalyzerMetadata,
    PlannedAnalyzer,
)


@dataclass(frozen=True, slots=True)
class RegisteredAnalyzer:
    """An analyser definition and its already-resolved availability state."""

    metadata: AnalyzerMetadata
    available: bool = True
    unavailable_reason: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.metadata, AnalyzerMetadata):
            raise TypeError("metadata must be AnalyzerMetadata")
        if type(self.available) is not bool:
            raise TypeError("available must be a boolean")
        if self.available and self.unavailable_reason is not None:
            raise ValueError("an available analyzer cannot have an unavailable_reason")
        if not self.available:
            if (
                not isinstance(self.unavailable_reason, str)
                or not self.unavailable_reason.strip()
            ):
                raise ValueError(
                    "an unavailable analyzer must have an unavailable_reason"
                )


class AnalyzerRegistry:
    """An immutable registry whose ``plan`` method performs no I/O or execution."""

    def __init__(self, analyzers: Iterable[RegisteredAnalyzer]) -> None:
        if isinstance(analyzers, (str, bytes)) or not isinstance(analyzers, Iterable):
            raise TypeError("analyzers must be an iterable of registrations")
        materialised = tuple(analyzers)
        if any(not isinstance(item, RegisteredAnalyzer) for item in materialised):
            raise TypeError("analyzers must contain RegisteredAnalyzer records")
        names = [item.metadata.name for item in materialised]
        if len(names) != len(set(names)):
            raise ValueError("analyzer names must be unique")
        self._analyzers = tuple(
            sorted(
                materialised,
                key=lambda item: (
                    item.metadata.priority,
                    item.metadata.name,
                    item.metadata.version,
                ),
            )
        )

    @property
    def analyzers(self) -> tuple[RegisteredAnalyzer, ...]:
        return self._analyzers

    def plan(self, request: AnalysisRequest) -> AnalysisPlan:
        """Match one request without probing tools, touching files, or running code."""

        if not isinstance(request, AnalysisRequest):
            raise TypeError("request must be an AnalysisRequest")
        candidates = tuple(
            _assess(registration, request) for registration in self._analyzers
        )

        if request.explicit_analyzer is not None:
            matches = tuple(
                candidate
                for candidate in candidates
                if candidate.name == request.explicit_analyzer
            )
            if not matches:
                return AnalysisPlan(
                    request=request,
                    status="not-applicable",
                    reason=(
                        f"explicit analyzer {request.explicit_analyzer!r} is not registered; "
                        "no fallback was selected"
                    ),
                    candidates=candidates,
                )
            selected = matches[0]
            if selected.status == "eligible":
                return AnalysisPlan(
                    request=request,
                    status="ready",
                    reason=f"explicit analyzer {selected.name!r} is eligible",
                    selected_analyzer=selected.name,
                    candidates=candidates,
                )
            return AnalysisPlan(
                request=request,
                status=(
                    "unavailable"
                    if selected.status == "unavailable"
                    else "not-applicable"
                ),
                reason=(
                    f"explicit analyzer {selected.name!r}: {selected.reason}; "
                    "no fallback was selected"
                ),
                candidates=candidates,
            )

        eligible = tuple(
            candidate for candidate in candidates if candidate.status == "eligible"
        )
        if eligible:
            selected = eligible[0]
            return AnalysisPlan(
                request=request,
                status="ready",
                reason=(f"selected {selected.name!r} by deterministic priority"),
                selected_analyzer=selected.name,
                candidates=candidates,
            )
        if any(candidate.status == "unavailable" for candidate in candidates):
            return AnalysisPlan(
                request=request,
                status="unavailable",
                reason="all applicable analyzers are unavailable",
                candidates=candidates,
            )
        return AnalysisPlan(
            request=request,
            status="not-applicable",
            reason="no analyzer supports the exact format and capability set",
            candidates=candidates,
        )


def _assess(
    registration: RegisteredAnalyzer,
    request: AnalysisRequest,
) -> PlannedAnalyzer:
    metadata = registration.metadata
    if request.artifact_format not in metadata.accepted_formats:
        status = "not-applicable"
        reason = f"does not accept artifact format {request.artifact_format!r}"
    else:
        missing = tuple(
            sorted(set(request.requested_capabilities) - set(metadata.capabilities))
        )
        if missing:
            status = "not-applicable"
            reason = "missing requested capabilities: " + ", ".join(missing)
        elif not registration.available:
            status = "unavailable"
            reason = str(registration.unavailable_reason)
        else:
            status = "eligible"
            reason = "accepts the exact format and requested capability set"
    return PlannedAnalyzer(
        name=metadata.name,
        version=metadata.version,
        priority=metadata.priority,
        status=status,
        reason=reason,
        accepted_formats=metadata.accepted_formats,
        capabilities=metadata.capabilities,
        execution_kind=metadata.execution_kind,
        network_required=metadata.network_required,
        output_schema_version=metadata.output_schema_version,
        metadata_sha256=metadata.digest,
    )


__all__ = ["AnalyzerRegistry", "RegisteredAnalyzer"]
