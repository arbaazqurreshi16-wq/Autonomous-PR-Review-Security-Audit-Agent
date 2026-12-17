"""Step 6 tests: GitHub Actions workflow, personal_projects profile, multi-profile CLI."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from pr_reviewer import cli
from pr_reviewer.diff_parser import parse_unified_diff
from pr_reviewer.profiles import PROFILES_DIR, ReviewProfile, RiskCategory, load_profile
from pr_reviewer.static_checks import check_file

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "pr_review.yml"
FIX = ROOT / "fixtures" / "sample_prs"


@pytest.fixture(autouse=True)
def isolate(monkeypatch, tmp_path):
    for v in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "DENTICARE_DRY_RUN"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.chdir(tmp_path)


# ---------------------------------------------------------------- profiles


class TestPersonalProjectsProfile:
    def test_loads_and_validates(self):
        p = load_profile("personal_projects")
        raw = json.loads((PROFILES_DIR / "personal_projects.json").read_text(encoding="utf-8"))
        assert ReviewProfile.model_validate(raw) == p
        assert p.domain_name == "personal_projects_ai_python"
        assert p.protected_entities == []

    def test_covers_requested_risks(self):
        p = load_profile("personal_projects")
        assert {RiskCategory.HARDCODED_SECRETS, RiskCategory.UNSAFE_FILE_COMMAND_EXECUTION,
                RiskCategory.NETWORK_CALL_RESILIENCE, RiskCategory.UNAUTHORIZED_RECORD_MUTATION,
                RiskCategory.SILENT_EXCEPTION_SWALLOWING} <= p.categories

    def test_suppresses_style(self):
        p = load_profile("personal_projects")
        for noise in ("formatting", "line_length", "naming", "type_hint_style"):
            assert p.is_suppressed(noise)
        assert not p.is_suppressed("network_call_resilience")

    def test_both_profiles_present_and_distinct(self):
        names = sorted(f.stem for f in PROFILES_DIR.glob("*.json"))
        assert names == ["modern_denticare", "personal_projects"]
        assert load_profile("modern_denticare").domain_name != load_profile("personal_projects").domain_name

    def test_network_checks_only_in_personal_profile(self):
        src = (
            "import requests, urllib.request\n"
            "def fetch(url, client, prompt):\n"
            "    r = requests.get(url)\n"
            "    ok = requests.get(url, timeout=10)\n"
            "    body = urllib.request.urlopen(url).read()\n"
            "    reply = client.messages.create(model='m', max_tokens=10, messages=[prompt])\n"
            "    try:\n"
            "        safe = client.messages.create(model='m', max_tokens=10, messages=[prompt])\n"
            "    except Exception as exc:\n"
            "        raise RuntimeError('llm failed') from exc\n"
            "    return r, ok, body, reply, safe\n"
        )
        n = len(src.splitlines())
        body = "".join("+" + l + "\n" for l in src.splitlines())
        f = parse_unified_diff(f"--- /dev/null\n+++ b/app/net.py\n@@ -0,0 +1,{n} @@\n{body}").files[0]
        personal = {(x.line, x.detector) for x in check_file(f, src, load_profile("personal_projects"))}
        assert personal == {(3, "static.http_no_timeout"), (5, "static.http_no_timeout"),
                            (6, "static.llm_call_unhandled")}
        assert not any(x.risk_area == "network_call_resilience"
                       for x in check_file(f, src, load_profile("modern_denticare")))


# ---------------------------------------------------------------- CLI with profiles


class TestCliProfiles:
    @pytest.mark.parametrize("profile", ["modern_denticare", "personal_projects"])
    def test_review_accepts_profile(self, capsys, profile):
        code = cli.main(["review", "--fixture", str(FIX / "pr_05_clinic_unsafe_export"), "--profile", profile])
        out = capsys.readouterr().out
        assert code == 0
        assert "Decision: REQUEST CHANGES" in out
        assert "shell=True" in out and "Hardcoded credential" in out

    def test_personal_profile_on_clean_fixture(self, capsys):
        assert cli.main(["review", "--fixture", "pr_04_clinic_clean_feature", "--profile", "personal_projects"]) == 0
        assert "Decision: APPROVE" in capsys.readouterr().out

    def test_unknown_profile_is_a_clean_error(self):
        with pytest.raises(SystemExit) as exc:
            cli.main(["review", "--fixture", "pr_04_clinic_clean_feature", "--profile", "nope"])
        assert "unknown profile" in str(exc.value)

    def test_exclude_globs(self, capsys):
        d = FIX / "pr_01_clinic_sqli"
        cli.main(["review", "--diff", str(d / "pr.diff"), "--repo", str(d / "repo"), "--exclude", "denticare_ops/*"])
        assert "Decision: APPROVE" in capsys.readouterr().out

    def test_markdown_summary(self, tmp_path, capsys):
        md = tmp_path / "summary.md"
        cli.main(["review", "--fixture", "pr_02_clinic_missing_auth", "--markdown", str(md)])
        text = md.read_text(encoding="utf-8")
        assert text.startswith("## 🔴 PR review: Request Changes")
        assert "`denticare_ops/equipment.py:42`" in text

    def test_github_submission_is_dry_run_by_default(self, capsys):
        code = cli.main(["review", "--fixture", "pr_04_clinic_clean_feature", "--json",
                         "--github-repo", "me/clinic-ops", "--pr-number", "3", "--commit-sha", "d" * 40,
                         "--pr-author", "me"])
        data = json.loads(capsys.readouterr().out)
        assert code == 0
        assert data["submit"]["status"] == "dry_run" and data["submit"]["dry_run"] is True
        assert data["github_payload"]["commit_id"] == "d" * 40

    def test_live_submission_without_token_fails_cleanly(self, monkeypatch, capsys):
        monkeypatch.setenv("DENTICARE_DRY_RUN", "0")
        code = cli.main(["review", "--fixture", "pr_04_clinic_clean_feature",
                         "--github-repo", "me/clinic-ops", "--pr-number", "3", "--commit-sha", "d" * 40])
        assert code == 2 and "GITHUB_TOKEN is not set" in capsys.readouterr().out


# ---------------------------------------------------------------- workflow


@pytest.fixture(scope="module")
def wf():
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    data["on"] = data.pop(True, data.get("on"))  # PyYAML reads the bare `on` key as boolean True
    return data


def _steps(wf, job):
    return wf["jobs"][job]["steps"]


def _run_text(wf, job):
    return "\n".join(s.get("run", "") for s in _steps(wf, job))


class TestWorkflow:
    def test_triggers(self, wf):
        assert list(wf["on"]) == ["pull_request"]
        assert wf["on"]["pull_request"]["types"] == ["opened", "synchronize", "reopened"]

    def test_dry_run_is_default(self, wf):
        assert wf["env"]["DENTICARE_DRY_RUN"] == "${{ vars.DENTICARE_DRY_RUN || '1' }}"
        review_step = next(s for s in _steps(wf, "review") if s.get("name") == "Review (dry-run)")
        assert review_step["env"]["DENTICARE_DRY_RUN"] == "1"
        assert "--github-repo" not in review_step["run"]

    def test_live_posting_is_gated(self, wf):
        posting = [s for s in _steps(wf, "review") if "--github-repo" in s.get("run", "")]
        assert len(posting) == 1
        step = posting[0]
        assert step["if"] == "env.DENTICARE_DRY_RUN == '0'"
        assert "GITHUB_TOKEN" in step["env"]
        # No other step gets a token.
        for s in _steps(wf, "review"):
            if s is not step:
                assert "GITHUB_TOKEN" not in (s.get("env") or {})

    def test_installs_and_tests_with_uv(self, wf):
        uses = [s.get("uses", "") for s in _steps(wf, "tests")]
        assert any(u.startswith("astral-sh/setup-uv@") for u in uses)
        assert any(u.startswith("actions/checkout@") for u in uses)
        text = _run_text(wf, "tests")
        assert "uv sync" in text and "uv run pytest" in text

    def test_review_uses_pr_diff_and_cli(self, wf):
        text = _run_text(wf, "review")
        assert 'git diff "origin/${BASE_REF}...HEAD" > pr.diff' in text
        assert "uv run python -m pr_reviewer.cli review --diff pr.diff --repo ." in text
        assert "$GITHUB_STEP_SUMMARY" in text
        assert "--exclude 'fixtures/**'" in text
        checkout = next(s for s in _steps(wf, "review") if s.get("uses", "").startswith("actions/checkout@"))
        assert checkout["with"]["fetch-depth"] == 0

    def test_artifact_upload_always(self, wf):
        up = next(s for s in _steps(wf, "review") if s.get("uses", "").startswith("actions/upload-artifact@"))
        assert up["if"] == "always()"
        for f in ("review.json", "review.md", "pr.diff"):
            assert f in up["with"]["path"]

    def test_minimal_permissions_and_no_inline_secrets(self, wf):
        assert wf["permissions"] == {"contents": "read", "pull-requests": "write"}
        raw = WORKFLOW.read_text(encoding="utf-8")
        assert not re.search(r"(sk-|ghp_|AKIA)[A-Za-z0-9]{8,}", raw)
        assert "${{ github.event.pull_request.title }}" not in raw  # no untrusted text interpolated into shell


# ---------------------------------------------------------------- git hygiene


def test_secrets_and_databases_ignored():
    import subprocess

    probe = [".env", ".env.local", "reviews.db", "x.sqlite3", ".denticare/reviews.sqlite3", "pkg/__pycache__/a.pyc",
             ".venv/bin/python"]
    res = subprocess.run(["git", "check-ignore", "--no-index", *probe], cwd=ROOT, capture_output=True, text=True)
    if res.returncode == 128:  # not a git checkout (e.g. exported tarball)
        pytest.skip("not a git repository")
    assert sorted(res.stdout.split()) == sorted(probe)
    res = subprocess.run(["git", "check-ignore", "--no-index", ".env.example"], cwd=ROOT, capture_output=True, text=True)
    assert res.returncode == 1  # .env.example is NOT ignored
