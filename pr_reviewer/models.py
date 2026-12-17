"""Shared result schema for every analysis stage (static, LLM, hybrid)."""

from __future__ import annotations

import hashlib
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Side = Literal["RIGHT", "LEFT"]
Severity = Literal["critical", "high", "medium", "low"]
FindingCategory = Literal["security", "bug", "logic", "reliability"]
FindingSource = Literal["static", "llm", "hybrid"]

SEVERITY_RANK: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Profile risk-area category -> reviewer-facing finding category.
RISK_TO_FINDING_CATEGORY: dict[str, FindingCategory] = {
    "sql_injection_input_validation": "security",
    "unauthorized_record_mutation": "security",
    "hardcoded_secrets": "security",
    "unsafe_file_command_execution": "security",
    "silent_exception_swallowing": "reliability",
    "off_by_one_none_bugs": "bug",
    "network_call_resilience": "reliability",
}


class Finding(BaseModel):
    """One review comment candidate, anchored to a real diff line.

    ``source`` semantics:
      * ``static``: deterministic AST/pattern check (``static_checks.py``).
      * ``llm``: produced by an LLM provider in the semantic stage.
      * ``hybrid``: produced by the semantic stage from code context plus
        deterministic signals (offline heuristics), or a static finding that
        the semantic stage confirmed and enriched.
    """

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(min_length=3)
    path: str = Field(min_length=1)
    line: int = Field(ge=1)
    side: Side = "RIGHT"
    severity: Severity
    category: FindingCategory
    source: FindingSource
    title: str = Field(min_length=3, max_length=160)
    explanation: str = Field(min_length=10)
    suggested_fix: str = Field(min_length=3)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_snippet: str = ""
    # Optional traceability, not required by consumers.
    risk_area: str | None = Field(default=None, description="Profile RiskCategory value this maps to")
    detector: str | None = Field(default=None, description="Rule or engine that produced it, e.g. static.sql_fstring")

    @field_validator("evidence_snippet")
    @classmethod
    def _trim_snippet(cls, v: str) -> str:
        v = v.strip("\n")
        return v if len(v) <= 400 else v[:397] + "..."

    @property
    def location(self) -> tuple[str, int, str]:
        return (self.path, self.line, self.side)


def make_finding_id(detector: str, path: str, line: int, side: str = "RIGHT") -> str:
    digest = hashlib.sha1(f"{detector}|{path}|{line}|{side}".encode()).hexdigest()[:10]
    return f"DC-{digest}"


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_RANK[f.severity], f.path, f.line, -f.confidence))
