"""End-to-end review pipeline shared by the webhook and local endpoints."""

from __future__ import annotations

import fnmatch
import re
import tempfile
from pathlib import Path

from pr_reviewer.auditor import LLMClient, audit_pr
from pr_reviewer.context import ContextExtractor
from pr_reviewer.diff_parser import ParsedDiff, parse_unified_diff
from pr_reviewer.profiles import ReviewProfile, load_profile
from pr_reviewer.static_checks import run_static_checks
from pr_reviewer.verifier import VerifiedReview, verify_and_filter_findings

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "sample_prs"
_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


def safe_name(value: str, what: str) -> str:
    if not _NAME_RE.match(value):
        raise ValueError(f"invalid {what}: {value!r}")
    return value


def resolve_profile(profile: str | ReviewProfile) -> ReviewProfile:
    return profile if isinstance(profile, ReviewProfile) else load_profile(safe_name(profile, "profile"))


def run_review(
    diff_text: str,
    repo_root: str | Path | None,
    profile: str | ReviewProfile = "modern_denticare",
    *,
    use_llm: bool = False,
    offline: bool = True,
    min_confidence: float = 0.70,
    llm_client: LLMClient | None = None,
    exclude: list[str] | None = None,
) -> VerifiedReview:
    """Run the full pipeline. ``exclude`` drops files matching any glob (e.g. ``fixtures/**``)."""
    prof = resolve_profile(profile)
    diff = parse_unified_diff(diff_text)
    if exclude:
        diff = ParsedDiff(files=[f for f in diff.files
                                 if not any(fnmatch.fnmatch(f.path, pat) for pat in exclude)])
    static = run_static_checks(diff, repo_root, prof)
    contexts = ContextExtractor(repo_root).for_diff(diff) if repo_root is not None else []
    findings = audit_pr(diff, contexts, prof, static, use_llm=use_llm, offline=offline,
                        llm_client=llm_client, apply_thresholds=False)
    return verify_and_filter_findings(findings, diff, min_confidence=min_confidence, review_profile=prof)


def run_review_with_files(diff_text: str, files: dict[str, str], profile: str | ReviewProfile = "modern_denticare",
                          **kw) -> VerifiedReview:
    """Run on in-memory head-revision files (written to a temp dir, paths sandboxed)."""
    with tempfile.TemporaryDirectory(prefix="denticare-review-") as tmp:
        root = Path(tmp).resolve()
        for rel, content in files.items():
            target = (root / rel).resolve()
            if not target.is_relative_to(root) or rel.startswith("/"):
                raise ValueError(f"unsafe file path: {rel!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return run_review(diff_text, root, profile, **kw)


def run_fixture(name: str, profile: str | ReviewProfile | None = None, **kw) -> tuple[VerifiedReview, dict]:
    import json

    d = FIXTURES_DIR / safe_name(name, "fixture")
    if not d.is_dir():
        raise FileNotFoundError(name)
    meta = json.loads((d / "metadata.json").read_text(encoding="utf-8"))
    review = run_review((d / meta["diff_file"]).read_text(encoding="utf-8"), d / meta["repo_dir"],
                        profile or meta.get("profile", "modern_denticare"), **kw)
    return review, meta
