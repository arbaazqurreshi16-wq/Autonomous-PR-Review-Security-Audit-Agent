"""GitHub Pull Request Review client.

Builds the payload for ``POST /repos/{owner}/{repo}/pulls/{pull_number}/reviews``
from a :class:`VerifiedReview`. Defaults to ``dry_run=True``: the payload is
returned (and optionally written to disk) and **no network request is made**.
With ``dry_run=False`` and a token (``GITHUB_TOKEN``), it sends the review
with ``httpx`` and reports the outcome as a :class:`SubmitResult`; it never
raises on HTTP or network failures.

Also exposes read-only helpers used by the webhook to fetch a PR's diff and
file contents at the head commit.
"""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import BaseModel

from pr_reviewer.verifier import VerifiedReview

logger = logging.getLogger(__name__)

API_URL = "https://api.github.com"
API_VERSION = "2022-11-28"
_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")


class GitHubClientError(RuntimeError):
    pass


class SubmitResult(BaseModel):
    status: Literal["dry_run", "submitted", "submitted_without_inline", "error"]
    dry_run: bool
    endpoint: str
    payload: dict[str, Any]
    http_status: int | None = None
    review_id: int | None = None
    html_url: str | None = None
    error: str | None = None
    saved_to: str | None = None


class GitHubReviewClient:
    def __init__(
        self,
        owner: str,
        repo: str,
        *,
        token: str | None = None,
        dry_run: bool = True,
        api_url: str = API_URL,
        output_dir: str | Path | None = None,
        timeout: float = 20.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not (_SLUG_RE.match(owner) and _SLUG_RE.match(repo)):
            raise ValueError(f"invalid owner/repo: {owner!r}/{repo!r}")
        self.owner, self.repo = owner, repo
        self.token = token if token is not None else os.environ.get("GITHUB_TOKEN")
        self.dry_run = dry_run
        self.api_url = api_url.rstrip("/")
        self.output_dir = Path(output_dir) if output_dir else None
        self.timeout = timeout
        self._transport = transport

    @classmethod
    def from_full_name(cls, full_name: str, **kw: Any) -> "GitHubReviewClient":
        owner, _, repo = full_name.partition("/")
        return cls(owner, repo, **kw)

    # -- payload ------------------------------------------------------------
    def reviews_endpoint(self, pull_number: int) -> str:
        return f"{self.api_url}/repos/{self.owner}/{self.repo}/pulls/{int(pull_number)}/reviews"

    @staticmethod
    def build_review_payload(review: VerifiedReview, commit_id: str) -> dict[str, Any]:
        if not _SHA_RE.match(commit_id or ""):
            raise ValueError(f"commit_id must be a git SHA, got {commit_id!r}")
        return {
            "commit_id": commit_id,
            "event": review.decision,
            "body": review.summary,
            "comments": [
                {"path": c.path, "line": c.line, "side": c.side, "body": c.body}
                for c in review.inline_comments
            ],
        }

    # -- HTTP -----------------------------------------------------------------
    def _client(self) -> httpx.Client:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "denticare-pr-reviewer",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return httpx.Client(headers=headers, timeout=self.timeout, transport=self._transport)

    def _save(self, pull_number: int, payload: dict[str, Any]) -> str | None:
        if self.output_dir is None:
            return None
        self.output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = self.output_dir / f"{self.owner}__{self.repo}__pr{int(pull_number)}__{payload['commit_id'][:12]}__{stamp}.json"
        path.write_text(json.dumps(payload, indent=2))
        return str(path)

    def submit_review(self, pull_number: int, review: VerifiedReview, commit_id: str) -> SubmitResult:
        payload = self.build_review_payload(review, commit_id)
        endpoint = self.reviews_endpoint(pull_number)
        saved = self._save(pull_number, payload)
        if self.dry_run:
            return SubmitResult(status="dry_run", dry_run=True, endpoint=endpoint, payload=payload, saved_to=saved)
        if not self.token:
            return SubmitResult(status="error", dry_run=False, endpoint=endpoint, payload=payload, saved_to=saved,
                                error="GITHUB_TOKEN is not set; refusing to send")
        try:
            with self._client() as client:
                resp = client.post(endpoint, json=payload)
                if resp.status_code == 422 and payload["comments"]:
                    # Usually a line GitHub won't map (e.g. stale commit). Fall back to a
                    # body-only review so the findings are not lost.
                    logger.warning("GitHub rejected inline comments (422): %s", resp.text[:300])
                    fallback = dict(payload, comments=[], body=payload["body"] + "\n\n" + "\n\n---\n\n".join(
                        f"`{c['path']}:{c['line']}`\n\n{c['body']}" for c in payload["comments"]))
                    resp2 = client.post(endpoint, json=fallback)
                    if resp2.is_success:
                        data = resp2.json()
                        return SubmitResult(status="submitted_without_inline", dry_run=False, endpoint=endpoint,
                                            payload=fallback, http_status=resp2.status_code, review_id=data.get("id"),
                                            html_url=data.get("html_url"), saved_to=saved,
                                            error=f"inline comments rejected: {resp.text[:300]}")
                    resp = resp2
                if not resp.is_success:
                    return SubmitResult(status="error", dry_run=False, endpoint=endpoint, payload=payload,
                                        http_status=resp.status_code, saved_to=saved,
                                        error=f"GitHub API {resp.status_code}: {resp.text[:500]}")
                data = resp.json()
                return SubmitResult(status="submitted", dry_run=False, endpoint=endpoint, payload=payload,
                                    http_status=resp.status_code, review_id=data.get("id"),
                                    html_url=data.get("html_url"), saved_to=saved)
        except httpx.HTTPError as exc:
            return SubmitResult(status="error", dry_run=False, endpoint=endpoint, payload=payload, saved_to=saved,
                                error=f"{type(exc).__name__}: {exc}")

    # -- read helpers (used by the webhook to build a snapshot) -------------
    def fetch_pr_diff(self, pull_number: int) -> str:
        url = f"{self.api_url}/repos/{self.owner}/{self.repo}/pulls/{int(pull_number)}"
        try:
            with self._client() as client:
                resp = client.get(url, headers={"Accept": "application/vnd.github.diff"})
        except httpx.HTTPError as exc:
            raise GitHubClientError(f"diff fetch failed: {exc}") from exc
        if not resp.is_success:
            raise GitHubClientError(f"diff fetch failed: HTTP {resp.status_code}")
        return resp.text

    def fetch_file(self, path: str, ref: str) -> str | None:
        if not _SHA_RE.match(ref):
            raise ValueError("ref must be a commit SHA")
        url = f"{self.api_url}/repos/{self.owner}/{self.repo}/contents/{path}"
        try:
            with self._client() as client:
                resp = client.get(url, params={"ref": ref}, headers={"Accept": "application/vnd.github.raw+json"})
        except httpx.HTTPError as exc:
            raise GitHubClientError(f"file fetch failed: {exc}") from exc
        if resp.status_code == 404:
            return None
        if not resp.is_success:
            raise GitHubClientError(f"file fetch failed for {path}: HTTP {resp.status_code}")
        return resp.text
