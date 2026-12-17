"""Step 4 tests: benchmark eval suite, self-approval fallback, background webhook."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from pr_reviewer.eval import (
    DEFAULT_FIXTURES,
    ExpectedFinding,
    PRResult,
    PostedComment,
    compute_metrics,
    load_labels,
    main,
    match_comments,
    render_markdown,
    run_eval,
)
from pr_reviewer.github_client import GitHubReviewClient
from pr_reviewer.pipeline import run_fixture
from pr_reviewer.webhook_app import PRSnapshot, ReviewStore, compute_signature, create_app

ROOT = Path(__file__).resolve().parent.parent
SHA = "c" * 40
SECRET = "step4-secret"


@pytest.fixture(autouse=True)
def no_keys(monkeypatch):
    for v in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "GITHUB_WEBHOOK_SECRET",
              "DENTICARE_SAME_AUTHOR_TOKEN", "GITHUB_TOKEN_LOGIN", "DENTICARE_BACKGROUND"):
        monkeypatch.delenv(v, raising=False)


@pytest.fixture(scope="module")
def offline_report():
    return run_eval()


# ---------------------------------------------------------------- labels


class TestLabels:
    def test_labels_cover_all_fixtures(self):
        labels = load_labels()
        fixtures = {p.name for p in DEFAULT_FIXTURES.iterdir() if p.is_dir()}
        assert set(labels) == fixtures and len(labels) >= 8
        clean = [n for n, l in labels.items() if l.is_clean]
        assert len(clean) >= 3
        for n in clean:
            assert labels[n].expected_decision == "APPROVE"
            assert set(labels[n].acceptable_decisions) == {"APPROVE", "COMMENT"}
        risks = {e.risk_area for l in labels.values() for e in l.expected_findings}
        assert {"sql_injection_input_validation", "unauthorized_record_mutation", "off_by_one_none_bugs",
                "silent_exception_swallowing", "unsafe_file_command_execution"} <= risks
        assert {l.split for l in labels.values()} == {"dev", "holdout"}

    def test_labels_point_at_real_added_lines(self):
        from pr_reviewer.diff_parser import parse_unified_diff

        for name, label in load_labels().items():
            diff = parse_unified_diff((DEFAULT_FIXTURES / name / "pr.diff").read_text(encoding="utf-8"))
            for e in label.expected_findings:
                assert diff.is_valid_inline_target(e.path, e.line, "RIGHT"), (name, e.id)


# ---------------------------------------------------------------- matching + metrics


def _c(line, sev="high", risk="sql_injection_input_validation", cat="security", path="a.py", valid=True):
    return PostedComment(path=path, line=line, side="RIGHT", severity=sev, category=cat, risk_area=risk,
                         source="static", title="t", confidence=0.9, valid_target=valid)


def _e(eid, line, risk="sql_injection_input_validation", cat="security", tol=2, min_sev="high", path="a.py"):
    return ExpectedFinding(id=eid, path=path, line=line, line_tolerance=tol, category=cat, risk_area=risk,
                           min_severity=min_sev)


class TestMatching:
    def test_tolerance_and_one_to_one(self):
        comments = [_c(10), _c(12), _c(30)]
        expected = [_e("A", 11), _e("B", 40)]
        m = match_comments(comments, expected)
        assert list(m.values()) == ["A"]  # only one of the two nearby comments may claim A
        assert m.keys() <= {0, 1}

    def test_severity_floor_category_and_path(self):
        assert match_comments([_c(5, sev="medium")], [_e("A", 5)]) == {}
        assert match_comments([_c(5, sev="critical")], [_e("A", 5)]) == {0: "A"}
        assert match_comments([_c(5, risk="hardcoded_secrets", cat="bug")], [_e("A", 5)]) == {}
        assert match_comments([_c(5, risk=None, cat="security")], [_e("A", 5)]) == {0: "A"}  # category fallback
        assert match_comments([_c(5, path="b.py")], [_e("A", 5)]) == {}

    def test_compute_metrics(self):
        def pr(name, clean, comments, expected, matched, ok=True, split="dev"):
            return PRResult(fixture=name, split=split, is_clean=clean, expected_decision="X",
                            acceptable_decisions=["X"], decision="X", payload_event="X", decision_correct=ok,
                            comments=comments, expected_ids=expected, matched_ids=matched, missed=[],
                            dropped_by_reason={}, submit_status="dry_run")
        c1, c2, c3 = _c(1), _c(2), _c(3, valid=False)
        c1.matched = "A"
        results = [
            pr("bug", False, [c1, c2], ["A", "B"], ["A"]),
            pr("clean1", True, [c3], [], [], ok=False),
            pr("clean2", True, [], [], []),
        ]
        m = compute_metrics(results)
        assert m.bug_detection_recall == 0.5
        assert m.precision == pytest.approx(1 / 3, abs=1e-4)
        assert m.clean_pr_false_positive_rate == 0.5
        assert m.clean_pr_blocking_rate == 0.5
        assert m.line_mapping_validity_rate == pytest.approx(2 / 3, abs=1e-4)
        assert m.decision_accuracy == pytest.approx(2 / 3, abs=1e-4)

    def test_empty_denominators_are_none(self):
        m = compute_metrics([])
        assert m.bug_detection_recall is None and m.precision is None and m.decision_accuracy is None


# ---------------------------------------------------------------- end-to-end eval


class TestEvalOffline:
    def test_metrics_are_sane(self, offline_report):
        r = offline_report
        assert r.mode == "offline" and r.overall.prs >= 8
        o = r.overall
        for v in (o.bug_detection_recall, o.precision, o.clean_pr_false_positive_rate,
                  o.line_mapping_validity_rate, o.decision_accuracy):
            assert v is not None and 0.0 <= v <= 1.0
        # Hard guarantees of the pipeline.
        assert o.line_mapping_validity_rate == 1.0
        assert all(r.submit_status == "dry_run" for r in r.results)
        # Regression floors (current offline result: recall 16/18, precision 16/19).
        assert o.bug_detection_recall >= 0.85
        assert o.precision >= 0.80
        assert o.clean_pr_false_positive_rate == 0.0
        assert o.decision_accuracy == 1.0
        assert r.by_split["dev"].bug_detection_recall == 1.0

    def test_counts_are_consistent(self, offline_report):
        o = offline_report.overall
        assert o.expected_findings == sum(len(l.expected_findings) for l in load_labels().values())
        assert o.matched_findings == sum(len(r.matched_ids) for r in offline_report.results)
        assert o.posted_comments == sum(len(r.comments) for r in offline_report.results)
        for res in offline_report.results:
            assert len(res.missed) + len(res.matched_ids) == len(res.expected_ids)

    def test_clean_prs_approve(self, offline_report):
        for res in offline_report.results:
            if res.is_clean:
                assert res.payload_event == "APPROVE" and res.comments == []

    def test_report_markdown_and_cli(self, tmp_path, capsys):
        report = tmp_path / "eval_report.md"
        out_json = tmp_path / "eval.json"
        assert main(["--offline", "--report", str(report), "--json", str(out_json)]) == 0
        text = report.read_text(encoding="utf-8")
        for section in ("# Modern Denticare PR Reviewer: Benchmark Report", "## Summary", "Bug detection recall",
                        "Precision", "Clean-PR false-positive rate", "Line-mapping validity", "Decision accuracy",
                        "## Recall by risk area", "## Per-PR results", "## Missed bugs",
                        "## Unmatched comments (false positives)", "## Method"):
            assert section in text
        assert "pr_08_clinic_clean_reminders" in text
        data = json.loads(out_json.read_text(encoding="utf-8"))
        assert data["overall"]["prs"] >= 8
        printed = capsys.readouterr().out
        assert "Bug detection recall" in printed and "report written to" in printed

    def test_split_filter(self):
        rep = run_eval(split="holdout")
        assert {r.split for r in rep.results} == {"holdout"} and rep.overall.prs == 4

    def test_use_llm_without_keys_falls_back(self):
        rep = run_eval(use_llm=True, offline=False, split="dev")
        assert rep.mode == "llm-requested-offline"
        assert rep.overall.bug_detection_recall == 1.0

    def test_llm_mode_with_injected_client(self):
        # A fake LLM that finds the holdout while-loop bug the offline heuristics miss.
        def fake(system, user):
            if "instalment_total" not in user:
                return {"findings": []}
            return {"findings": [{
                "path": "denticare_ops/billing.py", "line": 64, "severity": "high", "category": "logic",
                "title": "Loop reads one past the end", "explanation": "`<=` makes the last iteration index len(lines).",
                "suggested_fix": "Use `<`.", "confidence": 0.85, "risk_area": "off_by_one_none_bugs",
                "evidence_snippet": "while i <= len(lines):"}]}

        base = run_eval(split="holdout")
        rep = run_eval(split="holdout", use_llm=True, offline=False, llm_client=fake)
        assert rep.mode == "llm"
        assert rep.overall.matched_findings == base.overall.matched_findings + 1
        pr07 = next(r for r in rep.results if r.fixture == "pr_07_clinic_billing_mixed")
        assert "PR07-B3" in pr07.matched_ids
        assert any(c.source == "llm" and c.matched == "PR07-B3" for c in pr07.comments)

    def test_render_is_deterministic_apart_from_timestamp(self, offline_report):
        a = render_markdown(offline_report)
        assert a == render_markdown(offline_report)


# ---------------------------------------------------------------- self-approval fallback


class TestSelfApproval:
    def clean_review(self):
        review, _ = run_fixture("pr_04_clinic_clean_feature")
        assert review.decision == "APPROVE"
        return review

    def test_same_author_mode_downgrades_before_sending(self):
        res = GitHubReviewClient("d", "o", same_author_mode=True).submit_review(1, self.clean_review(), SHA)
        assert res.status == "dry_run" and res.event_sent == "COMMENT" and res.downgraded
        assert "would have been an **approval**" in res.payload["body"]
        assert res.notes and "same-author" in res.notes[0]

    def test_env_flag_enables_same_author_mode(self, monkeypatch):
        monkeypatch.setenv("DENTICARE_SAME_AUTHOR_TOKEN", "1")
        assert GitHubReviewClient("d", "o").submit_review(1, self.clean_review(), SHA).event_sent == "COMMENT"

    def test_token_login_matching_pr_author(self):
        client = GitHubReviewClient("d", "o", token_login="Clinic-Dev")
        assert client.submit_review(1, self.clean_review(), SHA, pr_author="clinic-dev").event_sent == "COMMENT"
        assert client.submit_review(1, self.clean_review(), SHA, pr_author="someone-else").event_sent == "APPROVE"

    def test_live_422_on_approve_retries_as_comment(self):
        sent = []

        def handler(request):
            body = json.loads(request.content)
            sent.append(body["event"])
            if body["event"] == "APPROVE":
                return httpx.Response(422, json={"message": "Unprocessable Entity",
                                                 "errors": ["Can not approve your own pull request"]})
            return httpx.Response(200, json={"id": 11, "html_url": "https://github.com/d/o/pull/1#r11"})

        res = GitHubReviewClient("d", "o", token="t", dry_run=False, transport=httpx.MockTransport(handler)
                                 ).submit_review(1, self.clean_review(), SHA)
        assert sent == ["APPROVE", "COMMENT"]
        assert res.status == "submitted" and res.event_sent == "COMMENT" and res.downgraded
        assert "approve your own pull request" in res.notes[0]
        assert "approve your own pull request" in res.payload["body"]

    def test_request_changes_never_downgraded(self):
        review, _ = run_fixture("pr_02_clinic_missing_auth")
        res = GitHubReviewClient("d", "o", same_author_mode=True).submit_review(1, review, SHA)
        assert res.event_sent == "REQUEST_CHANGES" and not res.downgraded


# ---------------------------------------------------------------- background webhook


def _event(sha=SHA, number=21, author="clinic-dev") -> bytes:
    return json.dumps({"action": "opened", "repository": {"full_name": "denticare/clinic-ops"},
                       "pull_request": {"number": number, "head": {"sha": sha}, "user": {"login": author}}}).encode()


def _post(client, body, delivery="d1"):
    return client.post("/webhook/github", content=body, headers={
        "X-GitHub-Event": "pull_request", "X-GitHub-Delivery": delivery,
        "X-Hub-Signature-256": compute_signature(SECRET, body)})


def _fetcher(name, calls):
    meta = json.loads((DEFAULT_FIXTURES / name / "metadata.json").read_text(encoding="utf-8"))

    def fetch(repo, number, sha):
        calls.append((repo, number, sha))
        return PRSnapshot(diff_text=(DEFAULT_FIXTURES / name / "pr.diff").read_text(encoding="utf-8"),
                          files={p: (DEFAULT_FIXTURES / name / "repo" / p).read_text(encoding="utf-8") for p in meta["changed_files"]})
    return fetch


class TestBackgroundWebhook:
    def test_acks_immediately_then_runs_in_background(self, tmp_path):
        calls: list = []
        app = create_app(webhook_secret=SECRET, db_path=tmp_path / "db.sqlite3",
                         pr_fetcher=_fetcher("pr_03_clinic_logic_silent_fail", calls))
        assert app.state.background is True
        client = TestClient(app)
        r = _post(client, _event())
        assert r.status_code == 202
        body = r.json()
        assert body["status"] == "accepted" and "decision" not in body
        # TestClient runs background tasks after the response is sent; the job has now finished.
        assert calls == [("denticare/clinic-ops", 21, SHA)]
        status = client.get(body["status_url"]).json()
        assert status["status"] == "completed" and status["decision"] == "REQUEST_CHANGES"
        assert status["result"]["submit"]["status"] == "dry_run"
        assert status["result"]["inline_comments"] == 4

    def test_duplicate_after_background_job(self, tmp_path):
        calls: list = []
        client = TestClient(create_app(webhook_secret=SECRET, db_path=tmp_path / "db.sqlite3",
                                       pr_fetcher=_fetcher("pr_01_clinic_sqli", calls)))
        assert _post(client, _event()).status_code == 202
        dup = _post(client, _event(), delivery="d2")
        assert dup.status_code == 200 and dup.json()["status"] == "duplicate"
        assert dup.json()["previous_status"] == "completed" and len(calls) == 1

    def test_background_failure_is_recorded_and_retryable(self, tmp_path):
        attempts: list = []
        good = _fetcher("pr_04_clinic_clean_feature", [])

        def flaky(repo, number, sha):
            attempts.append(1)
            if len(attempts) == 1:
                raise TimeoutError("GitHub API slow")
            return good(repo, number, sha)

        client = TestClient(create_app(webhook_secret=SECRET, db_path=tmp_path / "db.sqlite3", pr_fetcher=flaky))
        r1 = _post(client, _event())
        assert r1.status_code == 202
        st = client.get(r1.json()["status_url"]).json()
        assert st["status"] == "failed" and "TimeoutError" in st["error"]
        r2 = _post(client, _event(), delivery="retry")
        assert r2.status_code == 202 and r2.json()["status"] == "accepted"
        assert client.get(r2.json()["status_url"]).json()["decision"] == "APPROVE"

    def test_pr_author_reaches_github_client(self, tmp_path):
        seen = {}

        class SpyClient(GitHubReviewClient):
            def submit_review(self, pull_number, review, commit_id, *, pr_author=None):
                seen["author"] = pr_author
                return super().submit_review(pull_number, review, commit_id, pr_author=pr_author)

        client = TestClient(create_app(
            webhook_secret=SECRET, db_path=tmp_path / "db.sqlite3",
            pr_fetcher=_fetcher("pr_04_clinic_clean_feature", []),
            review_client_factory=lambda full: SpyClient.from_full_name(full, token_login="clinic-dev")))
        r = _post(client, _event(author="clinic-dev"))
        st = client.get(r.json()["status_url"]).json()
        assert seen["author"] == "clinic-dev"
        assert st["result"]["submit"]["event_sent"] == "COMMENT" and st["result"]["submit"]["downgraded"]

    def test_unknown_review_status_404(self, tmp_path):
        client = TestClient(create_app(webhook_secret=SECRET, db_path=tmp_path / "db.sqlite3"))
        assert client.get(f"/reviews/denticare/clinic-ops/1/{SHA}").status_code == 404

    def test_stale_processing_claim_is_reclaimable(self, tmp_path):
        store = ReviewStore(tmp_path / "db.sqlite3")
        assert store.claim("o/r", 1, SHA, "d1")
        assert not store.claim("o/r", 1, SHA, "d2")                  # in progress
        store._conn.execute("UPDATE reviews SET updated_at = '2000-01-01T00:00:00+00:00'")
        store._conn.commit()
        assert store.claim("o/r", 1, SHA, "d3")                      # worker presumed dead
        assert store.get("o/r", 1, SHA)["attempts"] == 2

    def test_inline_mode_still_available(self, tmp_path, monkeypatch):
        monkeypatch.setenv("DENTICARE_BACKGROUND", "0")
        client = TestClient(create_app(webhook_secret=SECRET, db_path=tmp_path / "db.sqlite3",
                                       pr_fetcher=_fetcher("pr_02_clinic_missing_auth", [])))
        r = _post(client, _event())
        assert r.status_code == 200 and r.json()["status"] == "reviewed"
