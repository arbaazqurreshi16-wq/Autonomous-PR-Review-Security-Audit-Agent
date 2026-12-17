"""Autonomous PR Review & Security Audit Agent for Modern Denticare.

Scope: clinic operations and data-integrity software (scheduling, inventory,
equipment maintenance, billing). No medical diagnosis logic is in scope.
"""

from pr_reviewer.auditor import audit_pr
from pr_reviewer.context import ContextExtractor, HunkContext, SymbolSpan
from pr_reviewer.static_checks import run_static_checks
from pr_reviewer.diff_parser import (
    ChangedLine,
    DiffHunk,
    FileDiff,
    ParsedDiff,
    is_valid_inline_target,
    parse_unified_diff,
)
from pr_reviewer.models import Finding
from pr_reviewer.profiles import (
    NoiseSuppressionRule,
    ReviewProfile,
    RiskArea,
    load_profile,
)

__all__ = [
    "ChangedLine",
    "Finding",
    "audit_pr",
    "run_static_checks",
    "ContextExtractor",
    "DiffHunk",
    "FileDiff",
    "HunkContext",
    "NoiseSuppressionRule",
    "ParsedDiff",
    "ReviewProfile",
    "RiskArea",
    "SymbolSpan",
    "is_valid_inline_target",
    "load_profile",
    "parse_unified_diff",
]
