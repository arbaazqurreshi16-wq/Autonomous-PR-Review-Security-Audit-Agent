"""Command-line entry point.

    uv run python -m pr_reviewer.cli review --fixture fixtures/sample_prs/pr_01_clinic_sqli --offline
    uv run python -m pr_reviewer.cli review --diff my_change.diff --repo path/to/checkout
    uv run python -m pr_reviewer.cli eval --offline
    uv run python -m pr_reviewer.cli serve --port 8010

A ``.env`` file in the working directory is loaded first (existing environment
variables win). Use ``--env-file`` to point elsewhere.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import textwrap
from pathlib import Path

from pr_reviewer._console import ensure_utf8_stdio
from pr_reviewer.pipeline import FIXTURES_DIR, run_review
from pr_reviewer.verifier import VerifiedReview

DECISION_LABEL = {
    "REQUEST_CHANGES": "REQUEST CHANGES  (blocking issues found)",
    "COMMENT": "COMMENT  (non-blocking notes)",
    "APPROVE": "APPROVE  (no issues in changed lines)",
}


# --------------------------------------------------------------------------
# .env
# --------------------------------------------------------------------------

def load_env_file(path: str | Path) -> list[str]:
    """Minimal KEY=VALUE loader. Does not override variables already set. Returns keys loaded."""
    p = Path(path)
    if not p.is_file():
        return []
    loaded = []
    for raw in p.read_text(encoding="utf-8-sig").splitlines():  # tolerate a BOM from Windows editors
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.removeprefix("export ").partition("=")
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value
            loaded.append(key)
    return loaded


# --------------------------------------------------------------------------
# review
# --------------------------------------------------------------------------

def _resolve_fixture(value: str) -> Path:
    p = Path(value)
    if p.is_dir():
        return p
    candidate = FIXTURES_DIR / value
    if candidate.is_dir():
        return candidate
    raise SystemExit(f"error: fixture not found: {value}")


def format_review(review: VerifiedReview, *, title: str, show_dropped: bool = True) -> str:
    out = [f"Review: {title}", "=" * (8 + len(title)),
           f"Decision: {DECISION_LABEL[review.decision]}", ""]
    if review.findings:
        out.append(f"Inline comments ({len(review.findings)}):")
        for i, f in enumerate(review.findings, 1):
            out.append(f"  {i}. [{f.severity.upper()}] {f.path}:{f.line} ({f.side})  {f.title}")
            out.append(f"     {f.category} · source={f.source} · confidence={f.confidence:.2f}"
                       + (f" · {f.risk_area}" if f.risk_area else ""))
            for line in textwrap.wrap(f.explanation.replace("\n", " "), 92):
                out.append(f"     {line}")
            out.append(f"     fix: {f.suggested_fix}")
            if f.evidence_snippet:
                out.append(f"     > {f.evidence_snippet}")
    else:
        out.append("Inline comments: none")
    if show_dropped:
        out.append("")
        if review.dropped_findings:
            out.append(f"Dropped before posting ({len(review.dropped_findings)}):")
            for d in review.dropped_findings:
                f = d.finding
                out.append(f"  - {d.reason:<18} {f.path}:{f.line}  {f.title}" + (f"  ({d.detail})" if d.detail else ""))
        else:
            out.append("Dropped before posting: none")
    s = review.stats
    out += ["", f"Stats: {s.get('findings_in', 0)} candidate findings -> {s.get('kept', 0)} posted, "
                f"{s.get('dropped', 0)} dropped"]
    return "\n".join(out)


def format_markdown(review: VerifiedReview, *, title: str, submit=None) -> str:
    """GitHub-flavoured summary (used for $GITHUB_STEP_SUMMARY in CI)."""
    icon = {"REQUEST_CHANGES": "🔴", "COMMENT": "🟠", "APPROVE": "✅"}[review.decision]
    out = [f"## {icon} PR review: {review.decision.replace('_', ' ').title()}", "", f"_{title}_", ""]
    if review.findings:
        out += ["| Severity | Location | Finding | Source | Confidence |", "|---|---|---|---|---|"]
        for f in review.findings:
            out.append(f"| {f.severity} | `{f.path}:{f.line}` | {f.title} | {f.source} | {f.confidence:.2f} |")
        out.append("")
        for f in review.findings:
            out += [f"<details><summary><code>{f.path}:{f.line}</code> · {f.title}</summary>", "",
                    f.explanation, "", f"**Suggested fix:** {f.suggested_fix}", "</details>", ""]
    else:
        out.append("No security or data-integrity issues found in the changed lines.")
    if review.dropped_findings:
        out += ["", f"<sub>{len(review.dropped_findings)} candidate finding(s) dropped by the verifier: "
                + ", ".join(sorted({d.reason for d in review.dropped_findings})) + "</sub>"]
    if submit is not None:
        mode = "dry-run (not posted)" if submit.dry_run else submit.status
        out += ["", f"**GitHub review:** {mode}, event `{submit.event_sent}`"]
        out += [f"- {n}" for n in submit.notes]
        if submit.error:
            out.append(f"- error: {submit.error}")
    return "\n".join(out) + "\n"


def cmd_review(args: argparse.Namespace) -> int:
    from pr_reviewer.github_client import GitHubReviewClient

    if args.fixture:
        d = _resolve_fixture(args.fixture)
        meta = json.loads((d / "metadata.json").read_text(encoding="utf-8"))
        diff_text = (d / meta.get("diff_file", "pr.diff")).read_text(encoding="utf-8")
        repo = d / meta.get("repo_dir", "repo")
        title = f"{d.name}: {meta.get('title', '')}".rstrip(": ")
    else:
        diff_path = Path(args.diff)
        if not diff_path.is_file():
            raise SystemExit(f"error: diff file not found: {args.diff}")
        diff_text = diff_path.read_text(encoding="utf-8")
        repo = Path(args.repo) if args.repo else None
        if repo is not None and not repo.is_dir():
            raise SystemExit(f"error: repo directory not found: {args.repo}")
        title = diff_path.name
        if repo is None:
            print("note: no --repo given; running pattern checks on diff lines only (no function context)",
                  file=sys.stderr)
    live = args.use_llm
    try:
        review = run_review(diff_text, repo, args.profile, use_llm=live, offline=not live,
                            min_confidence=args.min_confidence, exclude=args.exclude or None)
    except FileNotFoundError:
        raise SystemExit(f"error: unknown profile {args.profile!r} (see config/profiles/)")
    except ValueError as exc:
        raise SystemExit(f"error: {exc}")

    submit = None
    if args.github_repo:
        if not (args.pr_number and args.commit_sha):
            raise SystemExit("error: --github-repo needs --pr-number and --commit-sha")
        dry = os.environ.get("DENTICARE_DRY_RUN", "1").strip().lower() not in {"0", "false", "no", "off"}
        client = GitHubReviewClient.from_full_name(args.github_repo, dry_run=dry)
        submit = client.submit_review(args.pr_number, review, args.commit_sha, pr_author=args.pr_author)

    if args.json:
        payload = (submit.payload if submit else
                   GitHubReviewClient.build_review_payload(review, args.commit_sha or "0" * 40))
        out = {"review": review.model_dump(mode="json"), "github_payload": payload}
        if submit:
            out["submit"] = submit.model_dump(exclude={"payload"})
        print(json.dumps(out, indent=2))
    else:
        print(format_review(review, title=title, show_dropped=not args.hide_dropped))
        if submit:
            print(f"\nGitHub: {submit.status} (event={submit.event_sent}"
                  + (f", http={submit.http_status}" if submit.http_status else "") + ")"
                  + (f"\n  {submit.html_url}" if submit.html_url else "")
                  + "".join(f"\n  note: {n}" for n in submit.notes)
                  + (f"\n  error: {submit.error}" if submit.error else ""))
    if args.markdown:
        Path(args.markdown).write_text(format_markdown(review, title=title, submit=submit), encoding="utf-8")
    if submit is not None and submit.status == "error":
        return 2
    if args.fail_on_blocking and review.decision == "REQUEST_CHANGES":
        return 1
    return 0


# --------------------------------------------------------------------------
# eval / serve
# --------------------------------------------------------------------------

def cmd_eval(args: argparse.Namespace) -> int:
    from pr_reviewer import eval as evaluation

    argv = ["--use-llm"] if args.use_llm else ["--offline"]
    argv += ["--split", args.split, "--report", args.report, "--min-confidence", str(args.min_confidence)]
    if args.json:
        argv += ["--json", args.json]
    return evaluation.main(argv)


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn
    except ImportError:  # pragma: no cover
        raise SystemExit("error: uvicorn is not installed (uv sync)")
    if args.live:
        os.environ["DENTICARE_DRY_RUN"] = "0"
    dry = os.environ.get("DENTICARE_DRY_RUN", "1").lower() not in {"0", "false", "no", "off"}
    print(f"Modern Denticare PR reviewer on http://{args.host}:{args.port}  "
          f"(dry_run={dry}, signature_required={bool(os.environ.get('GITHUB_WEBHOOK_SECRET'))})")
    uvicorn.run("pr_reviewer.webhook_app:app", host=args.host, port=args.port, reload=args.reload,
                log_level=args.log_level)
    return 0


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m pr_reviewer.cli",
                                 description="Modern Denticare PR review & security audit agent")
    ap.add_argument("--env-file", default=".env", help="dotenv file to load first (default: .env if present)")
    sub = ap.add_subparsers(dest="command", required=True)

    r = sub.add_parser("review", help="review a fixture PR or a .diff file and print the result")
    src = r.add_mutually_exclusive_group(required=True)
    src.add_argument("--fixture", help="fixture directory or name, e.g. fixtures/sample_prs/pr_01_clinic_sqli")
    src.add_argument("--diff", help="path to a unified .diff file")
    r.add_argument("--repo", help="checkout of the PR head (for function context); used with --diff")
    mode = r.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", default=True, help="deterministic heuristics only (default)")
    mode.add_argument("--use-llm", action="store_true", help="add the LLM stage if ANTHROPIC_API_KEY/OPENAI_API_KEY is set")
    r.add_argument("--profile", default="modern_denticare")
    r.add_argument("--min-confidence", type=float, default=0.70)
    r.add_argument("--json", action="store_true", help="print VerifiedReview + GitHub payload as JSON")
    r.add_argument("--hide-dropped", action="store_true", help="do not list findings removed by the verifier")
    r.add_argument("--fail-on-blocking", action="store_true", help="exit 1 on REQUEST_CHANGES (for CI)")
    r.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip changed files matching this glob (repeatable), e.g. 'fixtures/**'")
    r.add_argument("--markdown", metavar="FILE", help="also write a Markdown summary (e.g. $GITHUB_STEP_SUMMARY)")
    gh = r.add_argument_group("GitHub submission (dry-run unless DENTICARE_DRY_RUN=0)")
    gh.add_argument("--github-repo", metavar="OWNER/REPO")
    gh.add_argument("--pr-number", type=int)
    gh.add_argument("--commit-sha")
    gh.add_argument("--pr-author", help="PR author login (enables the self-approval downgrade)")
    r.set_defaults(func=cmd_review)

    e = sub.add_parser("eval", help="run the benchmark over all fixtures and write eval_report.md")
    emode = e.add_mutually_exclusive_group()
    emode.add_argument("--offline", action="store_true", default=True)
    emode.add_argument("--use-llm", action="store_true")
    e.add_argument("--split", default="all", choices=["all", "dev", "holdout"])
    e.add_argument("--report", default="eval_report.md")
    e.add_argument("--json", default="")
    e.add_argument("--min-confidence", type=float, default=0.70)
    e.set_defaults(func=cmd_eval)

    s = sub.add_parser("serve", help="start the FastAPI webhook & review server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8010)
    s.add_argument("--reload", action="store_true")
    s.add_argument("--live", action="store_true", help="post reviews to GitHub (sets DENTICARE_DRY_RUN=0)")
    s.add_argument("--log-level", default="info")
    s.set_defaults(func=cmd_serve)
    return ap


def main(argv: list[str] | None = None) -> int:
    ensure_utf8_stdio()
    args = build_parser().parse_args(argv)
    load_env_file(args.env_file)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
