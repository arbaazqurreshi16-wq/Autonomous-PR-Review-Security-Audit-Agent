"""Stage 3: verify, de-duplicate and decide.

``verify_and_filter_findings`` is the last gate before anything is posted to
GitHub. In order, it:

1. **Line verification**: drops findings whose ``(path, line, side)`` is not
   a real line in the diff (GitHub rejects such inline comments).
2. **Evidence grounding**: when a finding carries ``evidence_snippet``, the
   snippet must match diff text near the target line in the same hunk.
   A match elsewhere in the hunk is kept but flagged (``evidence_offset``,
   small confidence penalty); no match in the hunk drops it as ungrounded.
3. **De-duplication**: findings about the same risk on the same line merge
   into one; when one side came from an LLM (whose line numbers drift) the
   match tolerates ``merge_window`` lines. If the merged findings came
   from different sources (static + llm) the result is ``source="hybrid"``
   with a confidence boost; the static anchor line is preferred.
4. **Suppression**: confidence below ``min_confidence`` and style-only
   noise (per the profile's noise rules) are dropped, then the profile's
   comment cap is applied.
5. **Decision**: ``REQUEST_CHANGES`` if any critical/high remains,
   ``COMMENT`` if only medium/low, else ``APPROVE``.

Every dropped finding is kept in ``dropped_findings`` with a reason, so the
benchmark can measure what each stage removed.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Iterable, Literal

from pydantic import BaseModel, Field

from pr_reviewer.diff_parser import DiffHunk, FileDiff, ParsedDiff, is_valid_inline_target
from pr_reviewer.models import SEVERITY_RANK, Finding, Side, sort_findings
from pr_reviewer.profiles import ReviewProfile

Decision = Literal["REQUEST_CHANGES", "COMMENT", "APPROVE"]
DropReason = Literal[
    "invalid_target", "ungrounded_evidence", "merged_duplicate", "low_confidence", "style_noise", "comment_cap"
]

GROUNDING_WINDOW = 3
SOURCE_PRIORITY = {"static": 0, "hybrid": 1, "llm": 2}
SEVERITY_LABEL = {"critical": "🛑 Critical", "high": "🔴 High", "medium": "🟠 Medium", "low": "🟡 Low"}


class InlineComment(BaseModel):
    path: str
    line: int
    side: Side
    body: str
    finding_id: str
    severity: str
    flags: list[str] = Field(default_factory=list)


class DroppedFinding(BaseModel):
    finding: Finding
    reason: DropReason
    detail: str = ""


class VerifiedReview(BaseModel):
    decision: Decision
    summary: str
    inline_comments: list[InlineComment]
    findings: list[Finding] = Field(default_factory=list, description="Kept findings, one per inline comment")
    dropped_findings: list[DroppedFinding] = Field(default_factory=list)
    stats: dict[str, object] = Field(default_factory=dict)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _norm(text: str) -> str:
    text = text.strip().removesuffix("...")
    return re.sub(r"\s+", " ", text).strip()


def _hunk_for(file_diff: FileDiff, line: int, side: str) -> DiffHunk | None:
    for h in file_diff.hunks:
        for ln in h.lines:
            if side == "RIGHT" and ln.new_line == line and ln.kind != "removed":
                return h
            if side == "LEFT" and ln.old_line == line and ln.kind != "added":
                return h
    return None


def _line_matches(snippet_line: str, diff_line: str) -> bool:
    s, d = _norm(snippet_line), _norm(diff_line)
    if not s or not d:
        return False
    return s in d or (len(d) >= 8 and d in s)


def check_grounding(finding: Finding, file_diff: FileDiff) -> tuple[str, str]:
    """Return (status, detail); status in {"grounded", "offset", "ungrounded", "no_evidence"}."""
    snippet_lines = [l for l in finding.evidence_snippet.splitlines() if _norm(l)]
    if not snippet_lines:
        return "no_evidence", ""
    hunk = _hunk_for(file_diff, finding.line, finding.side)
    if hunk is None:
        return "ungrounded", "target line not in any hunk"

    def pos(ln) -> int | None:
        return ln.new_line if finding.side == "RIGHT" else ln.old_line

    near = [ln.content for ln in hunk.lines
            if pos(ln) is not None and abs(pos(ln) - finding.line) <= GROUNDING_WINDOW]
    everywhere = [ln.content for ln in hunk.lines]
    if all(any(_line_matches(s, d) for d in near) for s in snippet_lines):
        return "grounded", ""
    if all(any(_line_matches(s, d) for d in everywhere) for s in snippet_lines):
        return "offset", f"evidence found in hunk but more than {GROUNDING_WINDOW} lines from line {finding.line}"
    return "ungrounded", "evidence_snippet does not appear in the target hunk"


def _same_issue(a: Finding, b: Finding, window: int) -> bool:
    # Deterministic detectors (static / offline heuristics) have exact anchors, so
    # they only merge on the same line. LLM line numbers drift, so a finding from
    # an LLM merges with anything about the same risk within ``window`` lines.
    tol = window if "llm" in (a.source, b.source) or (a.detector or "").startswith("llm") \
        or (b.detector or "").startswith("llm") else 0
    if a.path != b.path or a.side != b.side or abs(a.line - b.line) > tol:
        return False
    if a.risk_area and b.risk_area:
        return a.risk_area == b.risk_area
    return a.category == b.category


def _merge_pair(keep: Finding, other: Finding) -> Finding:
    # Anchor on the most precise source (static > hybrid > llm), then confidence.
    anchor, extra = sorted([keep, other], key=lambda f: (SOURCE_PRIORITY[f.source], -f.confidence))
    cross_source = keep.source != other.source
    conf = max(keep.confidence, other.confidence)
    if cross_source:
        conf = min(1.0, conf + 0.05)
    severity = min(keep.severity, other.severity, key=lambda s: SEVERITY_RANK[s])
    explanation = anchor.explanation
    if _norm(extra.explanation) not in _norm(explanation):
        explanation = f"{explanation}\n\nAlso noted: {extra.explanation}"
    return anchor.model_copy(update={
        "source": "hybrid" if cross_source else anchor.source,
        "confidence": round(conf, 4),
        "severity": severity,
        "explanation": explanation,
        "evidence_snippet": anchor.evidence_snippet or extra.evidence_snippet,
        "risk_area": anchor.risk_area or extra.risk_area,
    })


def _is_style_noise(f: Finding, profile: ReviewProfile | None) -> bool:
    if profile is None or f.risk_area:
        return False  # profile rule: noise rules never override a risk area
    text = f"{f.detector or ''} {f.title}".lower()
    for rule in profile.noise_suppression:
        for cat in rule.suppress_categories:
            if cat in text or cat.replace("_", " ") in text:
                return True
    return False


def render_comment(f: Finding, flags: list[str]) -> str:
    parts = [f"**{SEVERITY_LABEL[f.severity]} · {f.title}**", "", f.explanation, "", f"**Suggested fix:** {f.suggested_fix}"]
    meta = f"_{f.category} · source: {f.source} · confidence {f.confidence:.2f}"
    if f.risk_area:
        meta += f" · {f.risk_area}"
    if flags:
        meta += f" · flags: {', '.join(flags)}"
    parts += ["", meta + "_"]
    return "\n".join(parts)


def _decide(kept: list[Finding]) -> Decision:
    if any(f.severity in ("critical", "high") for f in kept):
        return "REQUEST_CHANGES"
    if kept:
        return "COMMENT"
    return "APPROVE"


def _summary(decision: Decision, kept: list[Finding], dropped: list[DroppedFinding], profile: ReviewProfile | None) -> str:
    name = profile.display_name if profile else "PR review"
    sev = Counter(f.severity for f in kept)
    lines = [f"## {name}: automated review", ""]
    if decision == "APPROVE":
        lines.append("No security or data-integrity issues found in the changed lines. ✅")
    else:
        counts = ", ".join(f"{sev[s]} {s}" for s in ("critical", "high", "medium", "low") if sev[s])
        lines.append(f"**Decision: {decision.replace('_', ' ').title()}** ({counts}).")
        lines.append("")
        for f in sort_findings(kept):
            lines.append(f"- `{f.path}:{f.line}` [{f.severity}] {f.title}")
    if dropped:
        reasons = Counter(d.reason for d in dropped)
        lines += ["", "<sub>Filtered before posting: " + ", ".join(f"{n} {r}" for r, n in reasons.items()) + "</sub>"]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# main entry
# --------------------------------------------------------------------------

def verify_and_filter_findings(
    findings: list[Finding],
    file_diffs: ParsedDiff | Iterable[FileDiff],
    min_confidence: float = 0.70,
    review_profile: ReviewProfile | None = None,
    *,
    merge_window: int = 3,
) -> VerifiedReview:
    diff = file_diffs if isinstance(file_diffs, ParsedDiff) else ParsedDiff(files=list(file_diffs))
    dropped: list[DroppedFinding] = []
    flags: dict[str, list[str]] = {}
    total_in = len(findings)

    # 1. line verification -------------------------------------------------
    stage: list[Finding] = []
    for f in findings:
        if is_valid_inline_target(diff, f.path, f.line, f.side):
            stage.append(f)
        else:
            known = diff.file(f.path) is not None
            detail = (f"{f.side} line {f.line} is not part of the diff for {f.path}" if known
                      else f"{f.path} is not in this diff")
            dropped.append(DroppedFinding(finding=f, reason="invalid_target", detail=detail))

    # 2. evidence grounding -------------------------------------------------
    grounded: list[Finding] = []
    for f in stage:
        status, detail = check_grounding(f, diff.file(f.path))  # type: ignore[arg-type]
        if status == "ungrounded":
            dropped.append(DroppedFinding(finding=f, reason="ungrounded_evidence", detail=detail))
            continue
        if status == "offset":
            f = f.model_copy(update={"confidence": round(max(0.0, f.confidence - 0.1), 4)})
            flags.setdefault(f.finding_id, []).append("evidence_offset")
        elif status == "no_evidence":
            flags.setdefault(f.finding_id, []).append("no_evidence")
        grounded.append(f)

    # 3. de-duplication -----------------------------------------------------
    merged: list[Finding] = []
    for f in sorted(grounded, key=lambda x: (x.path, x.line, SOURCE_PRIORITY[x.source], -x.confidence)):
        for i, existing in enumerate(merged):
            if _same_issue(existing, f, merge_window):
                combined = _merge_pair(existing, f)
                absorbed = f if combined.finding_id == existing.finding_id else existing
                flags[combined.finding_id] = sorted(set(flags.get(existing.finding_id, []) + flags.get(f.finding_id, [])))
                merged[i] = combined
                dropped.append(DroppedFinding(finding=absorbed, reason="merged_duplicate",
                                              detail=f"merged into {combined.finding_id}"))
                break
        else:
            merged.append(f)

    # 4. suppression --------------------------------------------------------
    kept: list[Finding] = []
    for f in merged:
        if f.confidence < min_confidence:
            dropped.append(DroppedFinding(finding=f, reason="low_confidence",
                                          detail=f"{f.confidence:.2f} < {min_confidence:.2f}"))
        elif _is_style_noise(f, review_profile):
            dropped.append(DroppedFinding(finding=f, reason="style_noise", detail="matches profile noise rule"))
        else:
            kept.append(f)
    kept = sort_findings(kept)
    if review_profile is not None:
        cap = review_profile.thresholds.max_comments_per_pr
        for f in kept[cap:]:
            dropped.append(DroppedFinding(finding=f, reason="comment_cap", detail=f"max {cap} comments per PR"))
        kept = kept[:cap]

    # 5. decision -------------------------------------------------------------
    decision = _decide(kept)
    comments = [InlineComment(path=f.path, line=f.line, side=f.side, body=render_comment(f, flags.get(f.finding_id, [])),
                              finding_id=f.finding_id, severity=f.severity, flags=flags.get(f.finding_id, []))
                for f in kept]
    stats: dict[str, object] = {
        "findings_in": total_in,
        "kept": len(kept),
        "dropped": len(dropped),
        "dropped_by_reason": dict(Counter(d.reason for d in dropped)),
        "kept_by_severity": dict(Counter(f.severity for f in kept)),
        "kept_by_source": dict(Counter(f.source for f in kept)),
        "min_confidence": min_confidence,
    }
    return VerifiedReview(decision=decision, summary=_summary(decision, kept, dropped, review_profile),
                          inline_comments=comments, findings=kept, dropped_findings=dropped, stats=stats)
