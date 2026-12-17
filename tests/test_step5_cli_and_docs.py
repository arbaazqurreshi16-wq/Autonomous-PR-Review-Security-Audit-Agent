"""Step 5 tests: CLI smoke tests and repository-readiness checks."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from pr_reviewer import cli

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures" / "sample_prs"


@pytest.fixture(autouse=True)
def isolate(monkeypatch, tmp_path):
    for v in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "DENTICARE_DRY_RUN"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.chdir(tmp_path)  # no stray .env or reports in the repo


def run_cli(capsys, *argv):
    code = cli.main(list(argv))
    return code, capsys.readouterr().out


class TestReviewCommand:
    def test_review_fixture_path(self, capsys):
        code, out = run_cli(capsys, "review", "--fixture", str(FIX / "pr_01_clinic_sqli"), "--offline")
        assert code == 0
        assert "Decision: REQUEST CHANGES" in out
        assert "Inline comments (4):" in out
        assert "[CRITICAL] denticare_ops/appointments.py:52 (RIGHT)" in out
        assert "fix:" in out and "Dropped before posting" in out

    def test_review_fixture_by_name_clean(self, capsys):
        code, out = run_cli(capsys, "review", "--fixture", "pr_08_clinic_clean_reminders")
        assert code == 0
        assert "Decision: APPROVE" in out and "Inline comments: none" in out

    def test_dropped_noise_is_listed(self, capsys):
        _, out = run_cli(capsys, "review", "--fixture", "pr_07_clinic_billing_mixed", "--min-confidence", "0.85")
        assert re.search(r"Dropped before posting \(\d+\):", out)
        assert "low_confidence" in out

    def test_hide_dropped(self, capsys):
        _, out = run_cli(capsys, "review", "--fixture", "pr_02_clinic_missing_auth", "--hide-dropped")
        assert "Dropped before posting" not in out

    def test_json_output(self, capsys):
        _, out = run_cli(capsys, "review", "--fixture", "pr_03_clinic_logic_silent_fail", "--json")
        data = json.loads(out)
        assert data["review"]["decision"] == "REQUEST_CHANGES"
        assert sorted(c["line"] for c in data["github_payload"]["comments"]) == [36, 41, 78, 85]

    def test_custom_diff_with_and_without_repo(self, capsys):
        d = FIX / "pr_05_clinic_unsafe_export"
        code, out = run_cli(capsys, "review", "--diff", str(d / "pr.diff"), "--repo", str(d / "repo"))
        assert code == 0 and "Decision: REQUEST CHANGES" in out and "shell=True" in out
        code, out = run_cli(capsys, "review", "--diff", str(d / "pr.diff"))
        assert code == 0 and "Decision:" in out  # regex fallback still runs

    def test_fail_on_blocking(self, capsys):
        assert cli.main(["review", "--fixture", "pr_02_clinic_missing_auth", "--fail-on-blocking"]) == 1
        assert cli.main(["review", "--fixture", "pr_04_clinic_clean_feature", "--fail-on-blocking"]) == 0

    def test_errors(self):
        with pytest.raises(SystemExit):
            cli.main(["review", "--fixture", "no_such_fixture"])
        with pytest.raises(SystemExit):
            cli.main(["review", "--diff", "missing.diff"])
        with pytest.raises(SystemExit):
            cli.main(["review"])  # one of --fixture/--diff is required


class TestEvalAndServe:
    def test_eval_command(self, capsys, tmp_path):
        report = tmp_path / "eval_report.md"
        code, out = run_cli(capsys, "eval", "--offline", "--report", str(report))
        assert code == 0 and report.is_file()
        assert "Bug detection recall" in out and "Decision accuracy" in out
        assert "## Summary" in report.read_text(encoding="utf-8")

    def test_serve_invokes_uvicorn(self, monkeypatch, capsys):
        import uvicorn

        seen = {}
        monkeypatch.setattr(uvicorn, "run", lambda app, **kw: seen.update(app=app, **kw))
        assert cli.main(["serve", "--port", "8010"]) == 0
        assert seen["app"] == "pr_reviewer.webhook_app:app" and seen["port"] == 8010
        assert "dry_run=True" in capsys.readouterr().out

    def test_serve_live_flag_disables_dry_run(self, monkeypatch, capsys):
        import uvicorn

        monkeypatch.setattr(uvicorn, "run", lambda app, **kw: None)
        cli.main(["serve", "--live"])
        assert os.environ["DENTICARE_DRY_RUN"] == "0"
        assert "dry_run=False" in capsys.readouterr().out

    def test_module_entry_point(self, tmp_path):
        proc = subprocess.run(
            [sys.executable, "-m", "pr_reviewer.cli", "review", "--fixture", "pr_04_clinic_clean_feature"],
            capture_output=True, text=True, encoding="utf-8", cwd=tmp_path, timeout=60,
            env={**os.environ, "PYTHONPATH": str(ROOT)},
        )
        assert proc.returncode == 0, proc.stderr
        assert "Decision: APPROVE" in proc.stdout


class TestEnvFile:
    def test_load_env_file_does_not_override(self, tmp_path, monkeypatch):
        env = tmp_path / ".env"
        env.write_text('# comment\nDENTICARE_TEST_A="from-file"\nexport DENTICARE_TEST_B=b\nDENTICARE_TEST_C=c\n', encoding="utf-8")
        monkeypatch.setenv("DENTICARE_TEST_C", "from-env")
        monkeypatch.delenv("DENTICARE_TEST_A", raising=False)
        monkeypatch.delenv("DENTICARE_TEST_B", raising=False)
        assert sorted(cli.load_env_file(env)) == ["DENTICARE_TEST_A", "DENTICARE_TEST_B"]
        assert os.environ["DENTICARE_TEST_A"] == "from-file"
        assert os.environ["DENTICARE_TEST_C"] == "from-env"
        assert cli.load_env_file(tmp_path / "missing") == []


class TestRepoReadiness:
    def test_gitignore(self):
        text = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        for entry in (".env", "*.db", "__pycache__/", ".venv/", ".pytest_cache/", ".denticare/", "*.sqlite3"):
            assert entry in text, entry
        assert "!.env.example" in text

    def test_env_example_has_no_secrets(self):
        text = (ROOT / ".env.example").read_text(encoding="utf-8")
        for var in ("DENTICARE_DRY_RUN", "GITHUB_TOKEN", "GITHUB_WEBHOOK_SECRET", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
            assert re.search(rf"^{var}=", text, re.M), var
        assert re.search(r"^DENTICARE_DRY_RUN=1$", text, re.M)
        for var in ("GITHUB_TOKEN", "GITHUB_WEBHOOK_SECRET", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
            assert re.search(rf"^{var}=$", text, re.M), f"{var} must be blank in the example"

    def test_readme_documents_commands_and_metrics(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for snippet in ("uv run pytest",
                        "uv run python -m pr_reviewer.cli review --fixture fixtures/sample_prs/pr_01_clinic_sqli --offline",
                        "uv run python -m pr_reviewer.cli eval --offline",
                        "uv run python -m pr_reviewer.cli serve --port 8010",
                        "DENTICARE_DRY_RUN", "GITHUB_TOKEN", "GITHUB_WEBHOOK_SECRET", "Bug detection recall",
                        "Modern Denticare"):
            assert snippet in readme, snippet

    def test_readme_metrics_match_eval(self):
        from pr_reviewer.eval import run_eval

        o = run_eval().overall
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert f"({o.matched_findings}/{o.expected_findings})" in readme
        assert f"({o.matched_comments}/{o.posted_comments})" in readme
