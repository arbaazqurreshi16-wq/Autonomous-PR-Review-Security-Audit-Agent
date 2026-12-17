"""PR benchmark evaluation for the Modern Denticare reviewer.

Runs the full pipeline on every fixture in ``fixtures/sample_prs``:

    diff_parser -> context -> static_checks -> auditor -> verifier -> github_client (dry-run)

and scores the posted review against ``tests/eval_labels.json``.

Metrics
-------
* ``bug_detection_recall``: expected findings matched by a posted inline comment / all expected findings.
* ``precision``: posted inline comments that match an expected finding / all posted inline comments.
* ``clean_pr_false_positive_rate``: clean PRs (no expected findings) that received any inline
  comment / all clean PRs. ``clean_pr_blocking_rate`` counts only critical/high comments.
* ``line_mapping_validity_rate``: comments in the GitHub payload whose (path, line, side) is a real
  diff line, checked independently against a fresh parse of the diff.
* ``decision_accuracy``: PRs whose review event is in the label's ``acceptable_decisions``.

A comment matches an expected finding when the path is equal, the line is within
``line_tolerance``, the risk area or category matches, and its severity is at least
``min_severity``. Matching is one-to-one, closest line first.

Usage::

    uv run python -m pr_reviewer.eval                 # offline heuristics (default)
    uv run python -m pr_reviewer.eval --use-llm       # adds the LLM stage if a provider key is set
    uv run python -m pr_reviewer.eval --split holdout --report eval_report.md --json eval.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from pr_reviewer._console import ensure_utf8_stdio
from pr_reviewer.auditor import _select_provider, audit_pr
from pr_reviewer.context import ContextExtractor
from pr_reviewer.diff_parser import is_valid_inline_target, parse_unified_diff
from pr_reviewer.github_client import GitHubReviewClient
from pr_reviewer.models import SEVERITY_RANK
from pr_reviewer.profiles import load_profile
from pr_reviewer.static_checks import run_static_checks
from pr_reviewer.verifier import verify_and_filter_findings

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURES = PROJECT_ROOT / "fixtures" / "sample_prs"
DEFAULT_LABELS = PROJECT_ROOT / "tests" / "eval_labels.json"
DEFAULT_REPORT = PROJECT_ROOT / "eval_report.md"
BLOCKING = {"critical", "high"}


# --------------------------------------------------------------------------
# label + result models
# --------------------------------------------------------------------------

class ExpectedFinding(BaseModel):
    id: str
    path: str
    line: int
    line_tolerance: int = 2
    category: str
    risk_area: str | None = None
    min_severity: Literal["critical", "high", "medium", "low"] = "low"
    description: str = ""


class FixtureLabel(BaseModel):
    split: str = "dev"
    expected_decision: str
    acceptable_decisions: list[str]
    expected_findings: list[ExpectedFinding] = Field(default_factory=list)

    @property
    def is_clean(self) -> bool:
        return not self.expected_findings


class PostedComment(BaseModel):
    path: str
    line: int
    side: str
    severity: str
    category: str
    risk_area: str | None
    source: str
    title: str
    confidence: float
    valid_target: bool
    matched: str | None = None


class PRResult(BaseModel):
    fixture: str
    split: str
    is_clean: bool
    expected_decision: str
    acceptable_decisions: list[str]
    decision: str
    payload_event: str
    decision_correct: bool
    comments: list[PostedComment]
    expected_ids: list[str]
    matched_ids: list[str]
    missed: list[ExpectedFinding]
    dropped_by_reason: dict[str, int]
    submit_status: str


class Metrics(BaseModel):
    prs: int
    expected_findings: int
    matched_findings: int
    posted_comments: int
    matched_comments: int
    bug_detection_recall: float | None
    precision: float | None
    clean_prs: int
    clean_prs_with_comments: int
    clean_pr_false_positive_rate: float | None
    clean_pr_blocking_rate: float | None
    valid_comments: int
    line_mapping_validity_rate: float | None
    decisions_correct: int
    decision_accuracy: float | None


class EvalReport(BaseModel):
    generated_at: str
    mode: str
    engine_note: str
    profile: str
    min_confidence: float
    overall: Metrics
    by_split: dict[str, Metrics]
    recall_by_risk_area: dict[str, dict[str, Any]]
    results: list[PRResult]


# --------------------------------------------------------------------------
# matching + metrics
# --------------------------------------------------------------------------

def comment_matches(c: PostedComment, e: ExpectedFinding) -> bool:
    if c.path != e.path or abs(c.line - e.line) > e.line_tolerance:
        return False
    if SEVERITY_RANK[c.severity] > SEVERITY_RANK[e.min_severity]:
        return False
    return (e.risk_area is not None and c.risk_area == e.risk_area) or c.category == e.category


def match_comments(comments: list[PostedComment], expected: list[ExpectedFinding]) -> dict[int, str]:
    """One-to-one greedy matching by line distance. Returns {comment_index: expected_id}."""
    pairs = sorted(
        ((abs(c.line - e.line), ci, e.id) for ci, c in enumerate(comments) for e in expected if comment_matches(c, e)),
    )
    used_c: set[int] = set()
    used_e: set[str] = set()
    out: dict[int, str] = {}
    for _, ci, eid in pairs:
        if ci in used_c or eid in used_e:
            continue
        out[ci] = eid
        used_c.add(ci)
        used_e.add(eid)
    return out


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def compute_metrics(results: list[PRResult]) -> Metrics:
    expected = sum(len(r.expected_ids) for r in results)
    matched = sum(len(r.matched_ids) for r in results)
    comments = [c for r in results for c in r.comments]
    clean = [r for r in results if r.is_clean]
    clean_fp = [r for r in clean if r.comments]
    clean_block = [r for r in clean if any(c.severity in BLOCKING for c in r.comments)]
    return Metrics(
        prs=len(results),
        expected_findings=expected,
        matched_findings=matched,
        posted_comments=len(comments),
        matched_comments=sum(1 for c in comments if c.matched),
        bug_detection_recall=_ratio(matched, expected),
        precision=_ratio(sum(1 for c in comments if c.matched), len(comments)),
        clean_prs=len(clean),
        clean_prs_with_comments=len(clean_fp),
        clean_pr_false_positive_rate=_ratio(len(clean_fp), len(clean)),
        clean_pr_blocking_rate=_ratio(len(clean_block), len(clean)),
        valid_comments=sum(1 for c in comments if c.valid_target),
        line_mapping_validity_rate=_ratio(sum(1 for c in comments if c.valid_target), len(comments)),
        decisions_correct=sum(1 for r in results if r.decision_correct),
        decision_accuracy=_ratio(sum(1 for r in results if r.decision_correct), len(results)),
    )


# --------------------------------------------------------------------------
# running
# --------------------------------------------------------------------------

def load_labels(path: str | Path = DEFAULT_LABELS) -> dict[str, FixtureLabel]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return {name: FixtureLabel.model_validate(v) for name, v in raw["fixtures"].items()}


def evaluate_fixture(name: str, label: FixtureLabel, *, fixtures_dir: Path = DEFAULT_FIXTURES,
                     profile_name: str = "modern_denticare", use_llm: bool = False, offline: bool = True,
                     min_confidence: float = 0.70, llm_client=None) -> PRResult:
    d = fixtures_dir / name
    meta = json.loads((d / "metadata.json").read_text(encoding="utf-8"))
    profile = load_profile(meta.get("profile", profile_name))
    repo = d / meta.get("repo_dir", "repo")

    diff = parse_unified_diff((d / meta.get("diff_file", "pr.diff")).read_text(encoding="utf-8"))          # diff_parser
    contexts = ContextExtractor(repo).for_diff(diff)                                       # context
    static = run_static_checks(diff, repo, profile)                                        # static_checks
    findings = audit_pr(diff, contexts, profile, static, use_llm=use_llm, offline=offline,  # auditor
                        llm_client=llm_client, apply_thresholds=False)
    review = verify_and_filter_findings(findings, diff, min_confidence=min_confidence,      # verifier
                                        review_profile=profile)
    commit = hashlib.sha1(name.encode()).hexdigest()
    submit = GitHubReviewClient("modern-denticare", "clinic-ops", dry_run=True).submit_review(  # github dry-run
        int(meta.get("number", 1)), review, commit)

    # Score what would actually be posted (the payload), re-validated against a fresh parse.
    fresh = parse_unified_diff((d / meta.get("diff_file", "pr.diff")).read_text(encoding="utf-8"))
    comments: list[PostedComment] = []
    for pc, f in zip(submit.payload["comments"], review.findings):
        comments.append(PostedComment(
            path=pc["path"], line=pc["line"], side=pc["side"], severity=f.severity, category=f.category,
            risk_area=f.risk_area, source=f.source, title=f.title, confidence=f.confidence,
            valid_target=is_valid_inline_target(fresh, pc["path"], pc["line"], pc["side"]),
        ))
    matches = match_comments(comments, label.expected_findings)
    for ci, eid in matches.items():
        comments[ci].matched = eid
    matched_ids = sorted(matches.values())
    event = submit.payload["event"]
    return PRResult(
        fixture=name, split=label.split, is_clean=label.is_clean,
        expected_decision=label.expected_decision, acceptable_decisions=label.acceptable_decisions,
        decision=review.decision, payload_event=event, decision_correct=event in label.acceptable_decisions,
        comments=comments, expected_ids=[e.id for e in label.expected_findings], matched_ids=matched_ids,
        missed=[e for e in label.expected_findings if e.id not in matched_ids],
        dropped_by_reason=dict(review.stats.get("dropped_by_reason", {})),  # type: ignore[arg-type]
        submit_status=submit.status,
    )


def run_eval(*, labels_path: str | Path = DEFAULT_LABELS, fixtures_dir: str | Path = DEFAULT_FIXTURES,
             use_llm: bool = False, offline: bool = True, min_confidence: float = 0.70,
             split: str = "all", llm_client=None) -> EvalReport:
    labels = load_labels(labels_path)
    fixtures_dir = Path(fixtures_dir)
    missing = sorted(set(labels) - {p.name for p in fixtures_dir.iterdir() if p.is_dir()})
    if missing:
        raise FileNotFoundError(f"labelled fixtures not found: {missing}")
    names = [n for n in sorted(labels) if split == "all" or labels[n].split == split]
    live = use_llm and not offline
    results = [evaluate_fixture(n, labels[n], fixtures_dir=fixtures_dir, use_llm=live, offline=not live,
                                min_confidence=min_confidence, llm_client=llm_client) for n in names]
    if not live:
        mode, note = "offline", "Offline deterministic heuristics only (no LLM calls)."
    elif llm_client is not None:
        mode, note = "llm", "LLM stage enabled with an injected client."
    else:
        provider = _select_provider()
        mode = "llm" if provider else "llm-requested-offline"
        note = (f"LLM stage enabled via {provider}." if provider else
                "LLM requested but no provider key/SDK available: offline heuristics were used.")

    by_split: dict[str, list[PRResult]] = defaultdict(list)
    for r in results:
        by_split[r.split].append(r)
    risk_total: Counter[str] = Counter()
    risk_hit: Counter[str] = Counter()
    for r in results:
        for eid in r.expected_ids:
            e = next(x for x in labels[r.fixture].expected_findings if x.id == eid)
            key = e.risk_area or e.category
            risk_total[key] += 1
            risk_hit[key] += eid in r.matched_ids
    return EvalReport(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        mode=mode, engine_note=note, profile="modern_denticare", min_confidence=min_confidence,
        overall=compute_metrics(results),
        by_split={k: compute_metrics(v) for k, v in sorted(by_split.items())},
        recall_by_risk_area={k: {"expected": risk_total[k], "matched": risk_hit[k],
                                 "recall": _ratio(risk_hit[k], risk_total[k])} for k in sorted(risk_total)},
        results=results,
    )


# --------------------------------------------------------------------------
# reporting
# --------------------------------------------------------------------------

def _pct(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:.1f}%"


METRIC_ROWS = [
    ("Bug detection recall", "bug_detection_recall", lambda m: f"{m.matched_findings}/{m.expected_findings}"),
    ("Precision", "precision", lambda m: f"{m.matched_comments}/{m.posted_comments}"),
    ("Clean-PR false-positive rate", "clean_pr_false_positive_rate", lambda m: f"{m.clean_prs_with_comments}/{m.clean_prs}"),
    ("Line-mapping validity", "line_mapping_validity_rate", lambda m: f"{m.valid_comments}/{m.posted_comments}"),
    ("Decision accuracy", "decision_accuracy", lambda m: f"{m.decisions_correct}/{m.prs}"),
]


def render_markdown(rep: EvalReport) -> str:
    splits = list(rep.by_split)
    out = [
        "# Modern Denticare PR Reviewer: Benchmark Report", "",
        f"- Generated: {rep.generated_at}",
        f"- Mode: `{rep.mode}`: {rep.engine_note}",
        f"- Profile: `{rep.profile}` · verifier min_confidence {rep.min_confidence:.2f}",
        f"- Fixtures: {rep.overall.prs} PRs ({rep.overall.clean_prs} clean), "
        f"{rep.overall.expected_findings} labelled bugs",
        "- Pipeline: diff_parser → context → static_checks → auditor → verifier → github_client (dry-run)", "",
        "## Summary", "",
        "| Metric | Overall | " + " | ".join(s.capitalize() for s in splits) + " |",
        "|---|---|" + "---|" * len(splits),
    ]
    for label, attr, frac in METRIC_ROWS:
        cells = [f"{_pct(getattr(rep.overall, attr))} ({frac(rep.overall)})"]
        cells += [f"{_pct(getattr(m, attr))} ({frac(m)})" for m in rep.by_split.values()]
        out.append(f"| {label} | " + " | ".join(cells) + " |")
    out += [
        "", "_dev_ fixtures were used while building the offline heuristics; _holdout_ fixtures were written "
        "and labelled before the reviewer was ever run on them and were not tuned against. "
        "Treat holdout numbers as the honest estimate.", "",
        "## Recall by risk area", "", "| Risk area | Matched | Recall |", "|---|---|---|",
    ]
    for k, v in rep.recall_by_risk_area.items():
        out.append(f"| `{k}` | {v['matched']}/{v['expected']} | {_pct(v['recall'])} |")
    out += ["", "## Per-PR results", "",
            "| Fixture | Split | Expected | Decision | ✓ | Bugs found | Comments | False positives |",
            "|---|---|---|---|---|---|---|---|"]
    for r in rep.results:
        fps = sum(1 for c in r.comments if not c.matched)
        found = f"{len(r.matched_ids)}/{len(r.expected_ids)}" if r.expected_ids else "n/a"
        out.append(f"| `{r.fixture}` | {r.split} | {r.expected_decision} | {r.payload_event} | "
                   f"{'✅' if r.decision_correct else '❌'} | {found} | {len(r.comments)} | {fps} |")
    missed = [(r.fixture, m) for r in rep.results for m in r.missed]
    out += ["", "## Missed bugs", ""]
    if missed:
        out += ["| Fixture | Bug | Location | Risk area | Description |", "|---|---|---|---|---|"]
        out += [f"| `{f}` | {m.id} | `{m.path}:{m.line}` | `{m.risk_area}` | {m.description} |" for f, m in missed]
    else:
        out.append("None.")
    fps = [(r.fixture, c) for r in rep.results for c in r.comments if not c.matched]
    out += ["", "## Unmatched comments (false positives)", ""]
    if fps:
        out += ["| Fixture | Location | Severity | Source | Title | Confidence |", "|---|---|---|---|---|---|"]
        out += [f"| `{f}` | `{c.path}:{c.line}` | {c.severity} | {c.source} | {c.title} | {c.confidence:.2f} |"
                for f, c in fps]
    else:
        out.append("None.")
    out += ["", "## Posted comments", "", "| Fixture | Location | Severity | Source | Matches | Valid target |",
            "|---|---|---|---|---|---|"]
    for r in rep.results:
        for c in r.comments:
            out.append(f"| `{r.fixture}` | `{c.path}:{c.line}` | {c.severity} | {c.source} | "
                       f"{c.matched or '-'} | {'yes' if c.valid_target else 'NO'} |")
    dropped = Counter()
    for r in rep.results:
        dropped.update(r.dropped_by_reason)
    out += ["", "## Verifier drops", "",
            ", ".join(f"{k}: {v}" for k, v in sorted(dropped.items())) or "None.", "",
            "## Method", "",
            "- A posted comment matches a labelled bug when the path is equal, the line is within the label's "
            "tolerance (default ±2), the risk area or category matches, and its severity is at least the "
            "label's `min_severity`. Matching is one-to-one, nearest line first.",
            "- Clean-PR false-positive rate counts a clean PR as a false positive if it receives any inline "
            "comment. A decision is correct if the payload's `event` is in the label's acceptable decisions "
            "(clean PRs accept APPROVE or COMMENT).",
            "- Line-mapping validity re-checks every comment in the GitHub payload against a fresh parse of the "
            "fixture diff, independently of the verifier.", ""]
    return "\n".join(out)


def print_summary(rep: EvalReport, stream=None) -> None:
    w = (stream or sys.stdout).write
    w(f"\nModern Denticare PR benchmark  ({rep.mode}; {rep.overall.prs} PRs, "
      f"{rep.overall.expected_findings} labelled bugs)\n")
    cols = ["overall", *rep.by_split]
    w(f"{'metric':<32}" + "".join(f"{c:>18}" for c in cols) + "\n")
    w("-" * (32 + 18 * len(cols)) + "\n")
    for label, attr, frac in METRIC_ROWS:
        ms = [rep.overall, *rep.by_split.values()]
        w(f"{label:<32}" + "".join(f"{_pct(getattr(m, attr)) + ' (' + frac(m) + ')':>18}" for m in ms) + "\n")
    missed = [f"{r.fixture}:{m.id}" for r in rep.results for m in r.missed]
    fps = [f"{r.fixture}:{c.path.split('/')[-1]}:{c.line}" for r in rep.results for c in r.comments if not c.matched]
    w(f"\nmissed: {', '.join(missed) or 'none'}\nfalse positives: {', '.join(fps) or 'none'}\n")


def main(argv: list[str] | None = None) -> int:
    ensure_utf8_stdio()
    ap = argparse.ArgumentParser(prog="python -m pr_reviewer.eval", description=__doc__.split("\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", default=True, help="offline heuristics only (default)")
    mode.add_argument("--use-llm", action="store_true", help="enable the LLM stage if ANTHROPIC/OPENAI key is set")
    ap.add_argument("--labels", default=str(DEFAULT_LABELS))
    ap.add_argument("--fixtures-dir", default=str(DEFAULT_FIXTURES))
    ap.add_argument("--report", default=str(DEFAULT_REPORT), help="markdown report path ('' to skip)")
    ap.add_argument("--json", dest="json_path", default="", help="also write raw results as JSON")
    ap.add_argument("--split", default="all", choices=["all", "dev", "holdout"])
    ap.add_argument("--min-confidence", type=float, default=0.70)
    args = ap.parse_args(argv)

    rep = run_eval(labels_path=args.labels, fixtures_dir=args.fixtures_dir, use_llm=args.use_llm,
                   offline=not args.use_llm, min_confidence=args.min_confidence, split=args.split)
    print_summary(rep)
    if args.report:
        Path(args.report).write_text(render_markdown(rep), encoding="utf-8")
        print(f"\nreport written to {args.report}")
    if args.json_path:
        Path(args.json_path).write_text(rep.model_dump_json(indent=2), encoding="utf-8")
        print(f"json written to {args.json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
