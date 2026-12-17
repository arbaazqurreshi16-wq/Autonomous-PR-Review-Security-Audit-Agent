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
    event_sent: str | None = None
    downgraded: bool = False
    notes: list[str] = []


def _error_message(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        msg = data.get("message", "")
        errors = data.get("errors") or []
        detail = "; ".join(e if isinstance(e, str) else e.get("message", "") for e in errors)
        return (f"{msg}: {detail}" if detail else msg)[:300] or resp.text[:300]
    except ValueError:
        return resp.text[:300]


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
        same_author_mode: bool | None = None,
        token_login: str | None = None,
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
        # The token's account authored the PRs it reviews (e.g. a personal token on your
        # own repo): GitHub rejects APPROVE from it, so send COMMENT up front.
        self.same_author_mode = (same_author_mode if same_author_mode is not None
                                 else os.environ.get("DENTICARE_SAME_AUTHOR_TOKEN", "").lower() in {"1", "true", "yes"})
        self.token_login = token_login if token_login is not None else os.environ.get("GITHUB_TOKEN_LOGIN")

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
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return str(path)

    @staticmethod
    def downgrade_approval(payload: dict[str, Any], reason: str) -> dict[str, Any]:
        """Turn an APPROVE payload into a COMMENT with an explanatory note."""
        note = ("\n\n> **Note:** no blocking issues were found and this review would have been an **approval**, "
                f"but it was posted as a comment instead ({reason}). GitHub does not allow the account that "
                "authored a pull request to approve it; use a separate bot/GitHub App identity to approve.")
        return dict(payload, event="COMMENT", body=payload["body"] + note)

    def submit_review(self, pull_number: int, review: VerifiedReview, commit_id: str,
                      *, pr_author: str | None = None) -> SubmitResult:
        payload = self.build_review_payload(review, commit_id)
        endpoint = self.reviews_endpoint(pull_number)
        notes: list[str] = []
        downgraded = False
        if payload["event"] == "APPROVE":
            reason = None
            if self.same_author_mode:
                reason = "same-author token mode is configured"
            elif pr_author and self.token_login and pr_author.lower() == self.token_login.lower():
                reason = f"the token belongs to the PR author @{pr_author}"
            if reason:
                payload, downgraded = self.downgrade_approval(payload, reason), True
                notes.append(f"APPROVE downgraded to COMMENT before sending: {reason}")
        saved = self._save(pull_number, payload)

        def result(status: str, **kw: Any) -> SubmitResult:
            final = kw.pop("payload", payload)
            return SubmitResult(status=status, dry_run=self.dry_run, endpoint=endpoint, payload=final,
                                saved_to=saved, event_sent=final["event"], downgraded=kw.pop("downgraded", downgraded),
                                notes=notes, **kw)

        if self.dry_run:
            return result("dry_run")
        if not self.token:
            return result("error", error="GITHUB_TOKEN is not set; refusing to send")
        try:
            with self._client() as client:
                resp = client.post(endpoint, json=payload)
                if resp.status_code == 422 and payload["event"] == "APPROVE":
                    # Most often "Can not approve your own pull request".
                    msg = _error_message(resp)
                    payload = self.downgrade_approval(payload, f"GitHub refused the approval: {msg}")
                    downgraded = True
                    notes.append(f"APPROVE rejected with 422 ({msg}); retried as COMMENT")
                    logger.warning("approval rejected (%s); retrying as COMMENT", msg)
                    resp = client.post(endpoint, json=payload)
                if resp.status_code == 422 and payload["comments"]:
                    # Usually a line GitHub won't map (e.g. stale commit). Fall back to a
                    # body-only review so the findings are not lost.
                    msg = _error_message(resp)
                    logger.warning("GitHub rejected inline comments (422): %s", msg)
                    payload = dict(payload, comments=[], body=payload["body"] + "\n\n" + "\n\n---\n\n".join(
                        f"`{c['path']}:{c['line']}`\n\n{c['body']}" for c in payload["comments"]))
                    notes.append(f"inline comments rejected ({msg}); moved into the review body")
                    resp2 = client.post(endpoint, json=payload)
                    if resp2.is_success:
                        data = resp2.json()
                        return result("submitted_without_inline", payload=payload, http_status=resp2.status_code,
                                      review_id=data.get("id"), html_url=data.get("html_url"),
                                      error=f"inline comments rejected: {msg}")
                    resp = resp2
                if not resp.is_success:
                    return result("error", payload=payload, http_status=resp.status_code,
                                  error=f"GitHub API {resp.status_code}: {resp.text[:500]}")
                data = resp.json()
                return result("submitted", payload=payload, http_status=resp.status_code,
                              review_id=data.get("id"), html_url=data.get("html_url"))
        except httpx.HTTPError as exc:
            return result("error", payload=payload, error=f"{type(exc).__name__}: {exc}")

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
