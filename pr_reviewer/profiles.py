"""Review profiles: the domain policy that tells the reviewer what matters.

A profile is plain JSON on disk (``config/profiles/<name>.json``) validated
into a :class:`ReviewProfile`. It names the domain, lists the high-priority
risk areas the agent must hunt for, and lists noise-suppression rules for
feedback it must *not* emit (style nitpicks etc.).
"""

from __future__ import annotations

import json
import re
from enum import StrEnum
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

PROFILES_DIR = Path(__file__).resolve().parent.parent / "config" / "profiles"

Slug = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]*$", min_length=2, max_length=64)]


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class RiskCategory(StrEnum):
    """The fixed set of risk areas a profile can enable."""

    SQL_INJECTION_INPUT_VALIDATION = "sql_injection_input_validation"
    UNAUTHORIZED_RECORD_MUTATION = "unauthorized_record_mutation"
    SILENT_EXCEPTION_SWALLOWING = "silent_exception_swallowing"
    HARDCODED_SECRETS = "hardcoded_secrets"
    UNSAFE_FILE_COMMAND_EXECUTION = "unsafe_file_command_execution"
    OFF_BY_ONE_NONE_BUGS = "off_by_one_none_bugs"
    NETWORK_CALL_RESILIENCE = "network_call_resilience"


class RiskArea(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: Slug
    category: RiskCategory
    title: str = Field(min_length=3)
    severity: Severity
    description: str = Field(min_length=10)
    # Plain-language cues the agent should look for (used in prompts later).
    indicators: list[str] = Field(min_length=1)
    # Optional regex hints for cheap pre-screening of added lines.
    pattern_hints: list[str] = Field(default_factory=list)
    # Concrete clinic entities this risk is most dangerous for.
    clinic_examples: list[str] = Field(default_factory=list)

    @field_validator("pattern_hints")
    @classmethod
    def _patterns_compile(cls, value: list[str]) -> list[str]:
        for pat in value:
            try:
                re.compile(pat)
            except re.error as exc:  # pragma: no cover - message path
                raise ValueError(f"invalid regex in pattern_hints: {pat!r} ({exc})") from exc
        return value


class NoiseSuppressionRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: Slug
    description: str = Field(min_length=10)
    # Finding categories/labels the agent must drop entirely.
    suppress_categories: list[str] = Field(min_length=1)
    # If true, the rule never suppresses a finding that maps to a risk area.
    never_override_risk_areas: bool = True


class ReviewThresholds(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    min_confidence_to_comment: float = Field(default=0.6, ge=0.0, le=1.0)
    max_comments_per_pr: int = Field(default=15, ge=1, le=100)
    block_merge_on: list[Severity] = Field(default_factory=lambda: [Severity.CRITICAL])


class ReviewProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    domain_name: Slug
    display_name: str
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    description: str
    # Explicit scope guard: things the reviewer must never opine on.
    out_of_scope: list[str] = Field(default_factory=list)
    # Data entities whose integrity is business-critical for the clinic.
    protected_entities: list[str] = Field(default_factory=list)
    risk_areas: list[RiskArea] = Field(min_length=1)
    noise_suppression: list[NoiseSuppressionRule] = Field(default_factory=list)
    thresholds: ReviewThresholds = Field(default_factory=ReviewThresholds)

    @model_validator(mode="after")
    def _check_unique_ids(self) -> "ReviewProfile":
        for label, items in (("risk_areas", self.risk_areas), ("noise_suppression", self.noise_suppression)):
            ids = [i.id for i in items]
            dupes = {i for i in ids if ids.count(i) > 1}
            if dupes:
                raise ValueError(f"duplicate {label} ids: {sorted(dupes)}")
        return self

    # -- convenience -----------------------------------------------------
    def risk_area(self, risk_id: str) -> RiskArea:
        for area in self.risk_areas:
            if area.id == risk_id:
                return area
        raise KeyError(risk_id)

    @property
    def categories(self) -> set[RiskCategory]:
        return {a.category for a in self.risk_areas}

    def is_suppressed(self, finding_category: str) -> bool:
        """True if a finding with this category label should be dropped as noise.

        Risk-area categories are never suppressed when the rule says so.
        """
        is_risk = finding_category in {c.value for c in self.categories}
        for rule in self.noise_suppression:
            if finding_category in rule.suppress_categories:
                if is_risk and rule.never_override_risk_areas:
                    continue
                return True
        return False


def load_profile(name_or_path: str | Path, profiles_dir: Path | None = None) -> ReviewProfile:
    """Load a profile by name (``modern_denticare``) or by explicit JSON path."""
    path = Path(name_or_path)
    if path.suffix != ".json":
        path = (profiles_dir or PROFILES_DIR) / f"{name_or_path}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    return ReviewProfile.model_validate(data)
