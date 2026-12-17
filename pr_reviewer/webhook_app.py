"""FastAPI service: GitHub webhook receiver + local review endpoint.

Endpoints
---------
* ``GET  /health``
* ``POST /webhook/github``: verifies ``X-Hub-Signature-256`` (HMAC-SHA256 of
  the raw body with ``GITHUB_WEBHOOK_SECRET``), handles ``pull_request``
  ``opened`` / ``synchronize`` / ``reopened``, claims the
  ``(repo_full_name, pr_number, head_sha)`` key in SQLite so redeliveries are
  skipped, runs the pipeline and submits the review (dry-run by default).
* ``POST /review/fixture`` (alias ``/review/local``): runs the pipeline on a
  bundled fixture or on raw diff text + head files, returning the
  ``VerifiedReview`` and the GitHub payload that would be posted.

Configuration (env): ``GITHUB_WEBHOOK_SECRET``, ``GITHUB_TOKEN``,
``DENTICARE_DB_PATH`` (default ``.denticare/reviews.sqlite3``),
``DENTICARE_DRY_RUN`` (default ``1``), ``DENTICARE_PROFILE``
(default ``modern_denticare``), ``DENTICARE_OUTPUT_DIR`` (dry-run payloads).
Run: ``uv run uvicorn pr_reviewer.webhook_app:app --port 8000``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, model_validator

from pr_reviewer.diff_parser import parse_unified_diff
from pr_reviewer.github_client import GitHubReviewClient
from pr_reviewer.pipeline import run_fixture, run_review_with_files
from pr_reviewer.verifier import VerifiedReview

logger = logging.getLogger(__name__)

HANDLED_ACTIONS = {"opened", "synchronize", "reopened"}
MAX_FILES_FETCHED = 50


# --------------------------------------------------------------------------
# signature
# --------------------------------------------------------------------------

def compute_signature(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify_signature(secret: str | None, body: bytes, header: str | None) -> bool:
    """True if ``header`` is a valid HMAC for ``body``. With no secret configured, always True."""
    if not secret:
        return True
    if not header or not header.startswith("sha256="):
        return False
    return hmac.compare_digest(compute_signature(secret, body), header.strip())


# --------------------------------------------------------------------------
# idempotency store
# --------------------------------------------------------------------------

class ReviewStore:
    """SQLite ledger keyed by (repo_full_name, pr_number, head_sha)."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS reviews (
                   repo_full_name TEXT NOT NULL,
                   pr_number      INTEGER NOT NULL,
                   head_sha       TEXT NOT NULL,
                   status         TEXT NOT NULL,
                   delivery_id    TEXT,
                   decision       TEXT,
                   result_json    TEXT,
                   error          TEXT,
                   attempts       INTEGER NOT NULL DEFAULT 1,
                   created_at     TEXT NOT NULL,
                   updated_at     TEXT NOT NULL,
                   PRIMARY KEY (repo_full_name, pr_number, head_sha)
               )"""
        )
        self._conn.commit()

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def claim(self, repo: str, pr: int, sha: str, delivery_id: str | None) -> bool:
        """Atomically claim the key. False if it was already processed or is in progress.

        A previously *failed* attempt can be re-claimed so a redelivery retries it.
        """
        now = self._now()
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO reviews (repo_full_name, pr_number, head_sha, status, delivery_id, created_at, updated_at)
                   VALUES (?, ?, ?, 'processing', ?, ?, ?)
                   ON CONFLICT (repo_full_name, pr_number, head_sha) DO UPDATE
                     SET status = 'processing', delivery_id = excluded.delivery_id,
                         attempts = reviews.attempts + 1, error = NULL, updated_at = excluded.updated_at
                     WHERE reviews.status = 'failed'""",
                (repo, pr, sha, delivery_id, now, now),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def complete(self, repo: str, pr: int, sha: str, decision: str, result: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE reviews SET status='completed', decision=?, result_json=?, updated_at=? "
                "WHERE repo_full_name=? AND pr_number=? AND head_sha=?",
                (decision, json.dumps(result), self._now(), repo, pr, sha),
            )
            self._conn.commit()

    def fail(self, repo: str, pr: int, sha: str, error: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE reviews SET status='failed', error=?, updated_at=? "
                "WHERE repo_full_name=? AND pr_number=? AND head_sha=?",
                (error[:2000], self._now(), repo, pr, sha),
            )
            self._conn.commit()

    def get(self, repo: str, pr: int, sha: str) -> dict[str, Any] | None:
        with self._lock:
            self._conn.row_factory = sqlite3.Row
            row = self._conn.execute(
                "SELECT * FROM reviews WHERE repo_full_name=? AND pr_number=? AND head_sha=?", (repo, pr, sha)
            ).fetchone()
            self._conn.row_factory = None
        return dict(row) if row else None

    def count(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM reviews").fetchone()[0])


# --------------------------------------------------------------------------
# PR snapshot fetching
# --------------------------------------------------------------------------

@dataclass
class PRSnapshot:
    diff_text: str
    files: dict[str, str]  # head-revision contents of changed files


PRFetcher = Callable[[str, int, str], PRSnapshot]


def github_fetcher(full_name: str, pr_number: int, head_sha: str) -> PRSnapshot:
    """Default fetcher: read-only GitHub API calls for the diff and head files."""
    client = GitHubReviewClient.from_full_name(full_name)
    diff_text = client.fetch_pr_diff(pr_number)
    files: dict[str, str] = {}
    for f in parse_unified_diff(diff_text).files[:MAX_FILES_FETCHED]:
        if f.status == "deleted" or f.is_binary:
            continue
        content = client.fetch_file(f.path, head_sha)
        if content is not None:
            files[f.path] = content
    return PRSnapshot(diff_text=diff_text, files=files)


# --------------------------------------------------------------------------
# request models
# --------------------------------------------------------------------------

class LocalReviewRequest(BaseModel):
    fixture: str | None = Field(default=None, description="Name of a folder in fixtures/sample_prs")
    diff: str | None = Field(default=None, description="Raw unified diff text")
    files: dict[str, str] = Field(default_factory=dict, description="Head-revision file contents keyed by path")
    profile: str = "modern_denticare"
    use_llm: bool = False
    offline: bool = True
    min_confidence: float = Field(default=0.70, ge=0.0, le=1.0)
    commit_id: str = "0" * 40

    @model_validator(mode="after")
    def _one_source(self) -> "LocalReviewRequest":
        if bool(self.fixture) == bool(self.diff):
            raise ValueError("provide exactly one of `fixture` or `diff`")
        return self


def _env_flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    return default if raw is None else raw.strip().lower() not in {"0", "false", "no", "off"}


# --------------------------------------------------------------------------
# app factory
# --------------------------------------------------------------------------

def create_app(
    *,
    webhook_secret: str | None = None,
    db_path: str | Path | None = None,
    dry_run: bool | None = None,
    profile: str | None = None,
    pr_fetcher: PRFetcher | None = None,
    review_client_factory: Callable[[str], GitHubReviewClient] | None = None,
    use_llm: bool | None = None,
) -> FastAPI:
    secret = webhook_secret if webhook_secret is not None else os.environ.get("GITHUB_WEBHOOK_SECRET") or None
    dry = dry_run if dry_run is not None else _env_flag("DENTICARE_DRY_RUN", True)
    prof = profile or os.environ.get("DENTICARE_PROFILE", "modern_denticare")
    llm = use_llm if use_llm is not None else _env_flag("DENTICARE_USE_LLM", False)
    store = ReviewStore(db_path or os.environ.get("DENTICARE_DB_PATH", ".denticare/reviews.sqlite3"))
    fetcher = pr_fetcher or github_fetcher
    out_dir = os.environ.get("DENTICARE_OUTPUT_DIR")
    make_client = review_client_factory or (
        lambda full_name: GitHubReviewClient.from_full_name(full_name, dry_run=dry, output_dir=out_dir)
    )

    app = FastAPI(title="Modern Denticare PR Reviewer", version="0.3.0")
    app.state.store = store
    app.state.dry_run = dry
    if not secret:
        logger.warning("GITHUB_WEBHOOK_SECRET not set: webhook signatures are NOT verified")

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "profile": prof, "dry_run": dry, "signature_required": bool(secret)}

    @app.post("/webhook/github")
    async def github_webhook(request: Request) -> JSONResponse:
        body = await request.body()
        if not verify_signature(secret, body, request.headers.get("X-Hub-Signature-256")):
            raise HTTPException(status_code=401, detail="invalid or missing X-Hub-Signature-256")
        event = request.headers.get("X-GitHub-Event", "")
        delivery = request.headers.get("X-GitHub-Delivery")
        if event == "ping":
            return JSONResponse({"status": "pong"})
        if event != "pull_request":
            return JSONResponse({"status": "ignored", "reason": f"event {event!r} not handled"}, status_code=202)
        try:
            payload = json.loads(body)
            action = payload["action"]
            repo = payload["repository"]["full_name"]
            pr = payload["pull_request"]
            number = int(pr["number"])
            head_sha = pr["head"]["sha"]
        except (ValueError, KeyError, TypeError) as exc:
            raise HTTPException(status_code=400, detail=f"malformed pull_request payload: {exc}") from exc
        if action not in HANDLED_ACTIONS:
            return JSONResponse({"status": "ignored", "reason": f"action {action!r} not handled"}, status_code=202)

        key = {"repo": repo, "pr_number": number, "head_sha": head_sha}
        if not store.claim(repo, number, head_sha, delivery):
            existing = store.get(repo, number, head_sha) or {}
            return JSONResponse({"status": "duplicate", **key, "previous_status": existing.get("status"),
                                 "decision": existing.get("decision")})
        try:
            snap = fetcher(repo, number, head_sha)
            review = run_review_with_files(snap.diff_text, snap.files, prof, use_llm=llm, offline=not llm)
            result = make_client(repo).submit_review(number, review, head_sha)
        except Exception as exc:  # record and let a redelivery retry
            logger.exception("review failed for %s#%s@%s", repo, number, head_sha)
            store.fail(repo, number, head_sha, f"{type(exc).__name__}: {exc}")
            return JSONResponse({"status": "failed", **key, "error": f"{type(exc).__name__}: {exc}"}, status_code=500)
        body_out = {"status": "reviewed", **key, "decision": review.decision,
                    "inline_comments": len(review.inline_comments), "submit": result.model_dump()}
        if result.status == "error":
            store.fail(repo, number, head_sha, result.error or "submit failed")
            body_out["status"] = "failed"
            return JSONResponse(body_out, status_code=502)
        store.complete(repo, number, head_sha, review.decision, body_out)
        return JSONResponse(body_out)

    def _local(req: LocalReviewRequest) -> dict[str, Any]:
        kw = dict(use_llm=req.use_llm, offline=req.offline, min_confidence=req.min_confidence)
        try:
            if req.fixture:
                review, _ = run_fixture(req.fixture, req.profile, **kw)
            else:
                review = run_review_with_files(req.diff or "", req.files, req.profile, **kw)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"unknown fixture or profile: {exc}") from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        payload = GitHubReviewClient.build_review_payload(review, req.commit_id)
        return {"review": review.model_dump(mode="json"), "github_payload": payload}

    @app.post("/review/fixture")
    def review_fixture(req: LocalReviewRequest) -> dict[str, Any]:
        return _local(req)

    @app.post("/review/local")
    def review_local(req: LocalReviewRequest) -> dict[str, Any]:
        return _local(req)

    return app


app = create_app()
