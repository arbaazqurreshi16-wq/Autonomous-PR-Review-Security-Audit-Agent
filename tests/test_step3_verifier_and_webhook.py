"""Step 3 tests: verifier, GitHub payload/client, webhook signature + idempotency."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from pr_reviewer.diff_parser import parse_unified_diff
from pr_reviewer.github_client import GitHubReviewClient
from pr_reviewer.models import Finding, make_finding_id
from pr_reviewer.pipeline import run_fixture
from pr_reviewer.profiles import load_profile
from pr_reviewer.verifier import verify_and_filter_findings
from pr_reviewer.webhook_app import PRSnapshot, compute_signature, create_app, verify_signature

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures" / "sample_prs"
PROFILE = load_profile("modern_denticare")
SHA = "a" * 40


@pytest.fixture(autouse=True)
def no_keys(monkeypatch):
    for v in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "GITHUB_WEBHOOK_SECRET"):
        monkeypatch.delenv(v, raising=False)


def fixture_diff(name: str):
    return parse_unified_diff((FIXTURES / name / "pr.diff").read_text(encoding="utf-8"))


def mk(line: int, *, source="static", path="denticare_ops/appointments.py", risk="sql_injection_input_validation",
       conf=0.9, sev="critical", category="security", evidence="", title="SQL built with f-string", side="RIGHT",
       detector=None) -> Finding:
    det = detector or f"{source}.test"
    return Finding(finding_id=make_finding_id(det, path, line, side), path=path, line=line, side=side,
                   severity=sev, category=category, source=source, title=title,
                   explanation=f"Explanation from {source} at {line}.", suggested_fix="Use placeholders.",
                   confidence=conf, evidence_snippet=evidence, risk_area=risk, detector=det)


# ---------------------------------------------------------------- verifier


class TestVerifier:
    def test_invalid_lines_are_dropped_with_reasons(self):
        diff = fixture_diff("pr_01_clinic_sqli")
        good = mk(61, evidence='sql = f"SELECT id')
        outside = mk(10)                      # context-free region, not in the hunk
        wrong_side = mk(61, side="LEFT")      # added line has no LEFT side
        other_file = mk(5, path="denticare_ops/missing.py")
        review = verify_and_filter_findings([good, outside, wrong_side, other_file], diff.files,
                                            review_profile=PROFILE)
        assert [(c.path, c.line) for c in review.inline_comments] == [("denticare_ops/appointments.py", 61)]
        reasons = {(d.finding.line, d.finding.side, d.finding.path): d.reason for d in review.dropped_findings}
        assert set(reasons.values()) == {"invalid_target"}
        assert len(reasons) == 3
        assert any("not in this diff" in d.detail for d in review.dropped_findings)
        assert review.stats["dropped_by_reason"] == {"invalid_target": 3}

    def test_ungrounded_evidence_dropped_and_offset_flagged(self):
        diff = fixture_diff("pr_03_clinic_logic_silent_fail")
        p = "denticare_ops/stock.py"
        grounded = mk(85, path=p, risk="silent_exception_swallowing", evidence="except Exception:", sev="high")
        fabricated = mk(41, path=p, risk="off_by_one_none_bugs", evidence="row = cache.lookup(item)", sev="high")
        far = mk(72, path=p, risk="off_by_one_none_bugs", evidence="pass", sev="high", conf=0.95)
        review = verify_and_filter_findings([grounded, fabricated, far], diff, review_profile=PROFILE)
        by_line = {c.line: c for c in review.inline_comments}
        assert set(by_line) == {85, 72}
        assert "evidence_offset" in by_line[72].flags
        assert {d.reason for d in review.dropped_findings} == {"ungrounded_evidence"}

    def test_static_and_llm_merge_into_hybrid(self):
        diff = fixture_diff("pr_01_clinic_sqli")
        static = mk(61, source="static", conf=0.9, evidence='sql = f"SELECT id')
        llm = mk(62, source="llm", conf=0.8, sev="high", title="Injection in patient search")  # line drift
        review = verify_and_filter_findings([static, llm], diff, review_profile=PROFILE)
        assert len(review.inline_comments) == 1
        kept = review.findings[0]
        assert kept.source == "hybrid"
        assert kept.line == 61                      # static anchor wins
        assert kept.confidence == pytest.approx(0.95)  # max + cross-source boost
        assert kept.severity == "critical"
        assert "Explanation from llm" in kept.explanation
        assert [d.reason for d in review.dropped_findings] == ["merged_duplicate"]

    def test_deterministic_findings_on_different_lines_do_not_merge(self):
        diff = fixture_diff("pr_01_clinic_sqli")
        a = mk(58, source="hybrid", conf=0.7, sev="high")
        b = mk(61, source="static", conf=0.95)
        review = verify_and_filter_findings([a, b], diff, review_profile=PROFILE)
        assert len(review.inline_comments) == 2

    def test_different_risks_same_line_do_not_merge(self):
        diff = fixture_diff("pr_01_clinic_sqli")
        a = mk(61, source="static")
        b = mk(61, source="llm", risk="hardcoded_secrets", title="Secret")
        assert len(verify_and_filter_findings([a, b], diff).inline_comments) == 2

    def test_low_confidence_and_style_noise_suppressed(self):
        diff = fixture_diff("pr_04_clinic_clean_feature")
        p = "denticare_ops/scheduling.py"
        low = mk(40, path=p, source="llm", conf=0.65, sev="medium", category="logic", risk=None, title="Maybe slot bug")
        style = mk(50, path=p, source="llm", conf=0.9, sev="low", category="bug", risk=None,
                   title="Line length exceeds 100", detector="llm.line_length")
        real = mk(62, path=p, source="llm", conf=0.8, sev="medium", category="logic", risk=None, title="Slot overlap")
        review = verify_and_filter_findings([low, style, real], diff, min_confidence=0.70, review_profile=PROFILE)
        assert [c.line for c in review.inline_comments] == [62]
        assert {d.reason for d in review.dropped_findings} == {"low_confidence", "style_noise"}
        assert review.decision == "COMMENT"

    def test_decision_rules(self):
        diff = fixture_diff("pr_01_clinic_sqli")
        assert verify_and_filter_findings([], diff).decision == "APPROVE"
        assert verify_and_filter_findings([mk(61, sev="high")], diff).decision == "REQUEST_CHANGES"
        assert verify_and_filter_findings([mk(61, sev="medium")], diff).decision == "COMMENT"

    def test_comment_cap(self):
        diff = fixture_diff("pr_03_clinic_logic_silent_fail")
        data = PROFILE.model_dump(mode="json")
        data["thresholds"]["max_comments_per_pr"] = 2
        capped = type(PROFILE).model_validate(data)
        p = "denticare_ops/stock.py"
        fs = [mk(l, path=p, risk=None, category="bug", sev="high", title=f"Bug {l}") for l in (36, 41, 78, 85)]
        review = verify_and_filter_findings(fs, diff, review_profile=capped)
        assert len(review.inline_comments) == 2
        assert sum(d.reason == "comment_cap" for d in review.dropped_findings) == 2


class TestPipelineOnFixtures:
    def test_clean_pr_approves_with_zero_comments(self):
        review, meta = run_fixture("pr_04_clinic_clean_feature")
        assert meta["expected_clean"]
        assert review.decision == "APPROVE"
        assert review.inline_comments == [] and review.dropped_findings == []
        payload = GitHubReviewClient.build_review_payload(review, SHA)
        assert payload["event"] == "APPROVE" and payload["comments"] == []

    @pytest.mark.parametrize("name", ["pr_01_clinic_sqli", "pr_02_clinic_missing_auth", "pr_03_clinic_logic_silent_fail"])
    def test_buggy_prs_request_changes_on_planted_lines(self, name):
        review, meta = run_fixture(name)
        assert review.decision == "REQUEST_CHANGES"
        commented = {(c.path, c.line) for c in review.inline_comments}
        assert commented == {(b["path"], b["line"]) for b in meta["planted_bugs"]}


# ---------------------------------------------------------------- GitHub client


class TestGitHubClient:
    def review(self):
        return run_fixture("pr_02_clinic_missing_auth")[0]

    def test_payload_shape(self):
        payload = GitHubReviewClient.build_review_payload(self.review(), SHA)
        assert set(payload) == {"commit_id", "event", "body", "comments"}
        assert payload["event"] == "REQUEST_CHANGES" and payload["commit_id"] == SHA
        for c in payload["comments"]:
            assert set(c) == {"path", "line", "side", "body"} and c["side"] == "RIGHT"
        with pytest.raises(ValueError):
            GitHubReviewClient.build_review_payload(self.review(), "not-a-sha")

    def test_dry_run_makes_no_requests_and_saves(self, tmp_path):
        def no_network(request):  # pragma: no cover - must never be called
            raise AssertionError("network used in dry-run")

        client = GitHubReviewClient("denticare", "ops", token="t", output_dir=tmp_path,
                                    transport=httpx.MockTransport(no_network))
        res = client.submit_review(7, self.review(), SHA)
        assert res.status == "dry_run" and res.dry_run
        assert res.endpoint == "https://api.github.com/repos/denticare/ops/pulls/7/reviews"
        assert json.loads(Path(res.saved_to).read_text(encoding="utf-8")) == res.payload

    def test_live_send_success(self):
        seen = {}

        def handler(request: httpx.Request):
            seen["auth"] = request.headers["Authorization"]
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json={"id": 99, "html_url": "https://github.com/x/pull/7#review-99"})

        client = GitHubReviewClient("denticare", "ops", token="tkn", dry_run=False,
                                    transport=httpx.MockTransport(handler))
        res = client.submit_review(7, self.review(), SHA)
        assert res.status == "submitted" and res.review_id == 99 and res.http_status == 200
        assert seen["auth"] == "Bearer tkn" and seen["body"]["event"] == "REQUEST_CHANGES"

    def test_live_send_without_token_refuses(self):
        res = GitHubReviewClient("denticare", "ops", dry_run=False).submit_review(7, self.review(), SHA)
        assert res.status == "error" and "GITHUB_TOKEN" in res.error

    def test_live_send_errors_are_reported_not_raised(self):
        def handler(request):
            raise httpx.ConnectError("down")

        res = GitHubReviewClient("d", "o", token="t", dry_run=False,
                                 transport=httpx.MockTransport(handler)).submit_review(1, self.review(), SHA)
        assert res.status == "error" and "ConnectError" in res.error

        res = GitHubReviewClient("d", "o", token="t", dry_run=False,
                                 transport=httpx.MockTransport(lambda r: httpx.Response(403, text="forbidden"))
                                 ).submit_review(1, self.review(), SHA)
        assert res.status == "error" and res.http_status == 403

    def test_422_falls_back_to_body_only_review(self):
        calls = []

        def handler(request):
            body = json.loads(request.content)
            calls.append(body)
            if body["comments"]:
                return httpx.Response(422, json={"message": "Line could not be resolved"})
            return httpx.Response(200, json={"id": 5})

        res = GitHubReviewClient("d", "o", token="t", dry_run=False,
                                 transport=httpx.MockTransport(handler)).submit_review(1, self.review(), SHA)
        assert res.status == "submitted_without_inline" and len(calls) == 2
        assert "denticare_ops/equipment.py:42" in calls[1]["body"]

    def test_rejects_bad_repo_names(self):
        with pytest.raises(ValueError):
            GitHubReviewClient("evil/../x", "repo")


# ---------------------------------------------------------------- webhook


SECRET = "s3cr3t-webhook"


def pr_event(action="opened", sha=SHA, number=12, repo="denticare/clinic-ops") -> bytes:
    return json.dumps({
        "action": action,
        "repository": {"full_name": repo},
        "pull_request": {"number": number, "head": {"sha": sha}},
    }).encode()


def fixture_fetcher(name: str, calls: list):
    meta = json.loads((FIXTURES / name / "metadata.json").read_text(encoding="utf-8"))
    repo_dir = FIXTURES / name / "repo"

    def fetch(full_name, number, sha):
        calls.append((full_name, number, sha))
        files = {p: (repo_dir / p).read_text(encoding="utf-8") for p in meta["changed_files"]}
        return PRSnapshot(diff_text=(FIXTURES / name / "pr.diff").read_text(encoding="utf-8"), files=files)

    return fetch


@pytest.fixture
def make_client(tmp_path):
    def _make(secret=SECRET, fixture="pr_01_clinic_sqli", calls=None, fetcher=None):
        calls = [] if calls is None else calls
        app = create_app(webhook_secret=secret, db_path=tmp_path / "reviews.sqlite3",
                         pr_fetcher=fetcher or fixture_fetcher(fixture, calls), background=False)
        return TestClient(app), calls, app
    return _make


def post(client, body: bytes, *, secret=SECRET, event="pull_request", sig=None, delivery="d-1"):
    headers = {"X-GitHub-Event": event, "X-GitHub-Delivery": delivery, "Content-Type": "application/json"}
    if sig is not None:
        headers["X-Hub-Signature-256"] = sig
    elif secret:
        headers["X-Hub-Signature-256"] = compute_signature(secret, body)
    return client.post("/webhook/github", content=body, headers=headers)


class TestSignature:
    def test_verify_signature_unit(self):
        body = b'{"a":1}'
        good = compute_signature(SECRET, body)
        assert verify_signature(SECRET, body, good)
        assert not verify_signature(SECRET, body, compute_signature("other", body))
        assert not verify_signature(SECRET, body + b" ", good)
        assert not verify_signature(SECRET, body, None)
        assert not verify_signature(SECRET, body, good.replace("sha256=", "sha1="))
        assert verify_signature(None, body, None)  # no secret configured

    def test_endpoint_accepts_valid_and_rejects_invalid(self, make_client):
        client, calls, _ = make_client()
        body = pr_event()
        assert post(client, body, sig="sha256=" + "0" * 64).status_code == 401
        assert post(client, body, sig="").status_code == 401
        r = client.post("/webhook/github", content=body, headers={"X-GitHub-Event": "pull_request"})
        assert r.status_code == 401
        assert calls == []  # nothing ran for rejected requests
        ok = post(client, body)
        assert ok.status_code == 200 and ok.json()["status"] == "reviewed"

    def test_no_secret_configured_skips_verification(self, make_client):
        client, _, _ = make_client(secret="")
        assert post(client, pr_event(), secret=None).status_code == 200


class TestWebhookFlow:
    def test_health(self, make_client):
        client, _, _ = make_client()
        r = client.get("/health")
        assert r.status_code == 200 and r.json()["status"] == "ok" and r.json()["dry_run"] is True

    def test_review_runs_in_dry_run(self, make_client):
        client, calls, _ = make_client(fixture="pr_02_clinic_missing_auth")
        r = post(client, pr_event())
        data = r.json()
        assert data["decision"] == "REQUEST_CHANGES" and data["inline_comments"] == 2
        assert data["submit"]["status"] == "dry_run"
        assert data["submit"]["payload"]["commit_id"] == SHA
        assert calls == [("denticare/clinic-ops", 12, SHA)]

    def test_duplicate_delivery_is_ignored(self, make_client):
        client, calls, app = make_client()
        first = post(client, pr_event(), delivery="d-1")
        dup = post(client, pr_event(), delivery="d-2")            # GitHub redelivery
        dup_action = post(client, pr_event("synchronize"), delivery="d-3")  # same head sha
        assert first.json()["status"] == "reviewed"
        assert dup.status_code == 200 and dup.json()["status"] == "duplicate"
        assert dup.json()["previous_status"] == "completed" and dup.json()["decision"] == "REQUEST_CHANGES"
        assert dup_action.json()["status"] == "duplicate"
        assert len(calls) == 1 and app.state.store.count() == 1

    def test_new_head_sha_or_pr_is_reviewed_again(self, make_client):
        client, calls, app = make_client()
        post(client, pr_event(sha="a" * 40))
        assert post(client, pr_event("synchronize", sha="b" * 40)).json()["status"] == "reviewed"
        assert post(client, pr_event(number=13)).json()["status"] == "reviewed"
        assert post(client, pr_event(repo="denticare/other")).json()["status"] == "reviewed"
        assert len(calls) == 4 and app.state.store.count() == 4

    def test_idempotency_survives_restart(self, tmp_path):
        calls: list = []
        db = tmp_path / "ledger.sqlite3"
        c1 = TestClient(create_app(webhook_secret=SECRET, db_path=db, pr_fetcher=fixture_fetcher("pr_01_clinic_sqli", calls),
                                   background=False))
        post(c1, pr_event())
        c2 = TestClient(create_app(webhook_secret=SECRET, db_path=db, pr_fetcher=fixture_fetcher("pr_01_clinic_sqli", calls),
                                   background=False))
        assert post(c2, pr_event()).json()["status"] == "duplicate"
        assert len(calls) == 1

    def test_failed_review_can_be_retried(self, make_client):
        attempts = []
        good = fixture_fetcher("pr_04_clinic_clean_feature", [])

        def flaky(repo, number, sha):
            attempts.append(1)
            if len(attempts) == 1:
                raise RuntimeError("GitHub API timeout")
            return good(repo, number, sha)

        client, _, app = make_client(fetcher=flaky)
        r1 = post(client, pr_event())
        assert r1.status_code == 500 and r1.json()["status"] == "failed"
        r2 = post(client, pr_event(), delivery="d-retry")
        assert r2.json()["status"] == "reviewed" and r2.json()["decision"] == "APPROVE"
        assert post(client, pr_event(), delivery="d-3").json()["status"] == "duplicate"
        assert app.state.store.get("denticare/clinic-ops", 12, SHA)["attempts"] == 2

    @pytest.mark.parametrize("event,action", [("issues", "opened"), ("pull_request", "closed"),
                                              ("pull_request", "labeled")])
    def test_unhandled_events_ignored(self, make_client, event, action):
        client, calls, _ = make_client()
        r = post(client, pr_event(action), event=event)
        assert r.status_code == 202 and r.json()["status"] == "ignored" and calls == []

    def test_ping_and_malformed(self, make_client):
        client, _, _ = make_client()
        assert post(client, b"{}", event="ping").json() == {"status": "pong"}
        assert post(client, b'{"action":"opened"}').status_code == 400


class TestLocalEndpoint:
    def test_fixture_review(self, make_client):
        client, _, _ = make_client()
        r = client.post("/review/fixture", json={"fixture": "pr_04_clinic_clean_feature"})
        data = r.json()
        assert r.status_code == 200
        assert data["review"]["decision"] == "APPROVE" and data["review"]["inline_comments"] == []
        assert data["github_payload"]["event"] == "APPROVE"

    def test_raw_diff_review(self, make_client):
        client, _, _ = make_client()
        name = "pr_03_clinic_logic_silent_fail"
        src = (FIXTURES / name / "repo/denticare_ops/stock.py").read_text(encoding="utf-8")
        r = client.post("/review/local", json={
            "diff": (FIXTURES / name / "pr.diff").read_text(encoding="utf-8"),
            "files": {"denticare_ops/stock.py": src},
            "profile": "modern_denticare",
        })
        data = r.json()
        assert data["review"]["decision"] == "REQUEST_CHANGES"
        assert sorted(c["line"] for c in data["github_payload"]["comments"]) == [36, 41, 78, 85]

    @pytest.mark.parametrize("body,code", [
        ({"fixture": "../../etc"}, 422),
        ({"fixture": "pr_99_missing"}, 404),
        ({"fixture": "pr_04_clinic_clean_feature", "profile": "nope"}, 404),
        ({}, 422),
        ({"diff": "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n", "files": {"../escape.py": "x"}}, 422),
    ])
    def test_bad_requests(self, make_client, body, code):
        client, _, _ = make_client()
        assert client.post("/review/fixture", json=body).status_code == code
