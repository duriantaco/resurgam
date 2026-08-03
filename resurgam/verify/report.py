"""Versioned differential verification artifacts and human-readable summaries."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class VerificationCase:
    case_id: str
    input_value: Any
    matched: bool
    comparison: Any
    original_observation_digest: str
    clone_observation_digest: str
    origin: str = "provided"


@dataclass(frozen=True)
class VerificationReport:
    schema_version: int
    original_sha256: str
    clone_sha256: str
    cases: tuple[VerificationCase, ...]
    policy: Any
    generated_probes: int = 0
    coverage: dict[str, Any] = field(
        default_factory=lambda: {
            "available": False,
            "reason": "No dynamic coverage backend was selected.",
        }
    )
    unexplored_regions: list[Any] = field(default_factory=list)

    @property
    def matched(self) -> int:
        return sum(case.matched for case in self.cases)

    @property
    def mismatched(self) -> int:
        return len(self.cases) - self.matched

    @property
    def agreement_rate(self) -> float:
        return self.matched / len(self.cases) if self.cases else 0.0

    @property
    def behavioural_confidence(self) -> float:
        """Observed agreement only; not a claim about unexplored inputs."""

        return self.agreement_rate

    def summary(self) -> str:
        coverage = (
            str(self.coverage.get("branch_coverage"))
            if self.coverage.get("available")
            else "unavailable"
        )
        return "\n".join(
            (
                f"Cases:                    {len(self.cases)}",
                f"Matched:                  {self.matched}",
                f"Known mismatches:         {self.mismatched}",
                f"Generated probes:         {self.generated_probes}",
                f"Observed branch coverage: {coverage}",
                f"Unexplored regions:       {len(self.unexplored_regions)}",
                f"Observed agreement:       {self.agreement_rate:.2%}",
            )
        )
