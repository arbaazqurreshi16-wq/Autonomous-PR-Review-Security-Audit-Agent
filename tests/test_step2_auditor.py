"""Step 2 tests: static checks, semantic auditor, Finding schema, offline mode."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from pr_reviewer.auditor import LLMReview, audit_pr, build_prompts
from pr_reviewer.context import ContextExtractor
from pr_reviewer.diff_parser import parse_unified_diff
from pr_reviewer.models import Finding, make_finding_id
from pr_reviewer.profiles import load_profile
from pr_reviewer.static_checks import check_file, run_static_checks

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures" / "sample_prs"
PR_IDS = sorted(p.name for p in FIXTURES.iterdir() if p.is_dir())
PROFILE = load_profile("modern_denticare")


@pytest.fixture(autouse=True)
def no_llm_keys(monkeypatch):
    """Every test runs as if no provider were configured unless it opts in."""
    for var in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "DENTICARE_LLM_PROVIDER"):
        monkeypatch.delenv(var, raising=False)


def load(pr_id: str):
    d = FIXTURES / pr_id
    meta = json.loads((d / "metadata.json").read_text(encoding="utf-8"))
    diff = parse_unified_diff((d / meta["diff_file"]).read_text(encoding="utf-8"))
    repo = d / meta["repo_dir"]
    return meta, diff, repo


def run(pr_id: str, **kw):
    meta, diff, repo = load(pr_id)
    static = run_static_checks(diff, repo, PROFILE)
    ctx = ContextExtractor(repo).for_diff(diff)
    return meta, static, audit_pr(diff, ctx, PROFILE, static, **kw)


def keyset(findings):
    return {(f.path, f.line, f.risk_area) for f in findings}


def planted(meta):
    return {(b["path"], b["line"], b["category"]) for b in meta["planted_bugs"]}


# ---------------------------------------------------------------- static stage


class TestStaticOnFixtures:
    def test_pr01_sql_interpolation(self):
        meta, diff, repo = load("pr_01_clinic_sqli")
        static = run_static_checks(diff, repo, PROFILE)
        by_line = {f.line: f for f in static}
        assert set(by_line) == {52, 61}
        assert by_line[52].detector == "static.sql_percent"
        assert by_line[61].detector == "static.sql_fstring"
        for f in static:
            assert f.source == "static" and f.side == "RIGHT"
            assert f.severity == "critical" and f.category == "security"
            assert f.risk_area == "sql_injection_input_validation"
            assert f.path == "denticare_ops/appointments.py"
        assert "% (day, status)" in by_line[52].evidence_snippet
        assert by_line[61].evidence_snippet.startswith('sql = f"SELECT')
        # Pre-existing parameterised queries in untouched methods are not flagged.
        assert all(f.line > 46 for f in static)

    def test_pr03_silent_exception(self):
        meta, diff, repo = load("pr_03_clinic_logic_silent_fail")
        static = run_static_checks(diff, repo, PROFILE)
        assert [(f.line, f.detector) for f in static] == [(85, "static.silent_except")]
        f = static[0]
        assert f.category == "reliability" and f.severity == "high" and f.confidence >= 0.9
        assert "commit" in f.explanation and "execute" in f.explanation
        assert f.evidence_snippet == "except Exception:"

    @pytest.mark.parametrize("pr_id", ["pr_02_clinic_missing_auth", "pr_04_clinic_clean_feature"])
    def test_no_static_noise(self, pr_id):
        _, diff, repo = load(pr_id)
        assert run_static_checks(diff, repo, PROFILE) == []


def _synthetic(source_after: str, added_lines: list[int], path: str = "app/mod.py"):
    """Build a one-file diff where the given new-file lines are additions."""
    lines = source_after.splitlines()
    body = []
    for i, text in enumerate(lines, start=1):
        body.append(("+" if i in added_lines else " ") + text)
    old_count = len(lines) - len(added_lines)
    diff_text = (f"--- a/{path}\n+++ b/{path}\n@@ -1,{old_count} +1,{len(lines)} @@\n" + "\n".join(body) + "\n")
    return parse_unified_diff(diff_text).files[0]


class TestStaticSynthetic:
    SRC = '''\
import os, subprocess, pickle, tarfile

SMS_API_KEY = "a8f7c6d5e4b3a2"
DATABASE_URL = "postgres://admin:hunter22@db.clinic.local/ops"
PAYMENT_TOKEN = os.environ["PAYMENT_TOKEN"]

def export_schedule(day, fmt):
    subprocess.run(f"pg_dump --table=appointments_{day} > /tmp/{day}.{fmt}", shell=True)
    os.system("rm -rf /tmp/" + day)
    eval(fmt)
    data = pickle.loads(day)
    with open("/srv/exports/" + fmt) as fh:
        return fh.read()

def restore(path):
    tarfile.open(path).extractall("/srv/restore")

def sync_stock(conn):
    try:
        conn.execute("UPDATE inventory_items SET synced = 1")
    except:
        pass

def legacy(conn, q):
    return conn.execute("SELECT * FROM t WHERE name = '%s'" % q)
'''

    def test_all_static_rules_fire_on_added_lines(self):
        added = list(range(1, 24))  # everything except `legacy`
        f = _synthetic(self.SRC, added)
        findings = check_file(f, self.SRC, PROFILE)
        dets = {(x.line, x.detector) for x in findings}
        assert (3, "static.hardcoded_secret") in dets
        assert (4, "static.hardcoded_secret") in dets
        assert not any(x.line == 5 for x in findings)  # env lookup is fine
        assert (8, "static.subprocess_shell") in dets
        assert (9, "static.os_system") in dets
        assert (10, "static.eval_exec") in dets
        assert (11, "static.unsafe_deserialise") in dets
        assert (12, "static.unsafe_path") in dets
        assert (16, "static.archive_extractall") in dets
        assert (21, "static.silent_except") in dets
        # `legacy` (lines 24-25) is pre-existing code: not reported.
        assert not any(x.line >= 24 for x in findings)
        assert all(x.source == "static" and x.side == "RIGHT" for x in findings)

    def test_changed_lines_only(self):
        f = _synthetic(self.SRC, [25])
        findings = check_file(f, self.SRC, PROFILE)
        assert [(x.line, x.detector) for x in findings] == [(25, "static.sql_percent")]

    def test_regex_fallback_for_non_python(self):
        src = 'const key = "sk_live_51HxYzAbCdEf";\nconst ok = 1;\n'
        f = _synthetic(src, [1], path="web/pay.js")
        findings = check_file(f, src, PROFILE)
        assert [x.line for x in findings] == [1]
        assert findings[0].risk_area == "hardcoded_secrets"

    def test_profile_gates_checks(self):
        data = json.loads((ROOT / "config/profiles/modern_denticare.json").read_text(encoding="utf-8"))
        data["risk_areas"] = [a for a in data["risk_areas"] if a["id"] != "hardcoded_credentials"]
        from pr_reviewer.profiles import ReviewProfile

        narrowed = ReviewProfile.model_validate(data)
        f = _synthetic(self.SRC, list(range(1, 24)))
        assert not any(x.risk_area == "hardcoded_secrets" for x in check_file(f, self.SRC, narrowed))


# ---------------------------------------------------------------- semantic stage


class TestSemanticOffline:
    def test_pr02_missing_and_late_auth(self):
        meta, static, findings = run("pr_02_clinic_missing_auth", offline=True)
        assert static == []
        by_line = {f.line: f for f in findings}
        assert set(by_line) == {42, 62}
        assert by_line[42].detector == "heuristic.missing_auth"
        assert "MaintenanceService.delete_record" in by_line[42].explanation
        assert "DELETE on equipment_maintenance" in by_line[42].explanation
        assert by_line[62].detector == "heuristic.auth_order"
        assert "after" in by_line[62].explanation and "bypassed" in by_line[62].explanation
        for f in findings:
            assert f.severity == "critical" and f.category == "security"
            assert f.risk_area == "unauthorized_record_mutation"
        assert keyset(findings) == planted(meta)

    def test_pr03_logic_bugs_and_enrichment(self):
        meta, static, findings = run("pr_03_clinic_logic_silent_fail", offline=True)
        by_line = {f.line: f for f in findings}
        assert by_line[36].detector == "heuristic.off_by_one" and by_line[36].category == "logic"
        assert by_line[41].detector == "heuristic.none_deref" and "fetchone" in by_line[41].explanation
        assert by_line[78].detector == "heuristic.none_deref" and "unit_prices.get" in by_line[78].explanation
        # Static hit is enriched with scope and business impact, not duplicated.
        silent = by_line[85]
        assert silent.source == "hybrid" and silent.detector == "static.silent_except"
        assert "BillingUpdater.bill_consumables" in silent.explanation and "invoices" in silent.explanation
        assert sum(1 for f in findings if f.line == 85) == 1
        assert keyset(findings) == planted(meta)

    def test_pr01_validation_complements_static(self):
        meta, static, findings = run("pr_01_clinic_sqli", offline=True)
        assert keyset(findings) == planted(meta)
        val = [f for f in findings if f.detector == "heuristic.unvalidated_sql_params"]
        assert {f.line for f in val} == {48, 58}
        assert "`day`" in val[0].explanation or "`day`" in val[1].explanation

    def test_pr04_clean_feature_zero_findings(self):
        meta, static, findings = run("pr_04_clinic_clean_feature", offline=True)
        assert meta["expected_clean"] is True
        assert static == [] and findings == []

    def test_unthresholded_pr04_still_clean(self):
        _, _, findings = run("pr_04_clinic_clean_feature", offline=True, apply_thresholds=False)
        assert findings == []

    @pytest.mark.parametrize("pr_id", PR_IDS)
    def test_findings_land_on_valid_diff_lines(self, pr_id):
        _, diff, _ = load(pr_id)
        _, _, findings = run(pr_id, offline=True)
        for f in findings:
            assert diff.is_valid_inline_target(f.path, f.line, f.side)

    def test_offline_is_deterministic(self):
        a = run("pr_03_clinic_logic_silent_fail", offline=True)[2]
        b = run("pr_03_clinic_logic_silent_fail", offline=True)[2]
        assert [f.model_dump() for f in a] == [f.model_dump() for f in b]


# ---------------------------------------------------------------- Finding schema


class TestFindingSchema:
    BASE = dict(
        finding_id="DC-1234567890", path="a.py", line=3, side="RIGHT", severity="high", category="bug",
        source="static", title="Thing broke", explanation="A long enough explanation.",
        suggested_fix="Fix it", confidence=0.8, evidence_snippet="x = y",
    )

    def test_valid_roundtrip(self):
        f = Finding(**self.BASE)
        assert Finding.model_validate_json(f.model_dump_json()) == f

    @pytest.mark.parametrize("field,value", [
        ("confidence", 1.5), ("confidence", -0.1), ("side", "MIDDLE"), ("severity", "urgent"),
        ("category", "style"), ("source", "human"), ("line", 0), ("title", ""),
    ])
    def test_rejects_invalid(self, field, value):
        with pytest.raises(ValidationError):
            Finding(**(self.BASE | {field: value}))

    def test_rejects_unknown_fields(self):
        with pytest.raises(ValidationError):
            Finding(**(self.BASE | {"surprise": 1}))

    def test_ids_are_stable_and_distinct(self):
        assert make_finding_id("d", "a.py", 3) == make_finding_id("d", "a.py", 3)
        assert make_finding_id("d", "a.py", 3) != make_finding_id("d", "a.py", 4)

    def test_all_fixture_findings_validate(self):
        for pr_id in PR_IDS:
            for f in run(pr_id, offline=True)[2]:
                Finding.model_validate(f.model_dump())


# ---------------------------------------------------------------- LLM wiring / offline fallback


class TestLLMFallback:
    def test_no_keys_falls_back_to_offline(self):
        online = run("pr_03_clinic_logic_silent_fail", use_llm=True, offline=False)[2]
        offline = run("pr_03_clinic_logic_silent_fail", offline=True)[2]
        assert [f.model_dump() for f in online] == [f.model_dump() for f in offline]

    def test_key_without_sdk_does_not_crash(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-real-key")
        monkeypatch.setenv("OPENAI_API_KEY", "test-not-a-real-key")
        monkeypatch.setitem(sys.modules, "anthropic", None)  # import -> ImportError
        monkeypatch.setitem(sys.modules, "openai", None)
        meta, _, findings = run("pr_02_clinic_missing_auth", use_llm=True)
        assert keyset(findings) == planted(meta)

    def test_llm_client_errors_never_crash(self):
        def boom(system, user):
            raise ConnectionError("network down")

        meta, _, findings = run("pr_02_clinic_missing_auth", llm_client=boom)
        assert keyset(findings) == planted(meta)

    def test_garbage_llm_output_ignored(self):
        meta, _, findings = run("pr_02_clinic_missing_auth", llm_client=lambda s, u: "not json at all")
        assert keyset(findings) == planted(meta)

    def test_offline_flag_skips_llm(self):
        called = []
        run("pr_04_clinic_clean_feature", offline=True, llm_client=lambda s, u: called.append(1) or "{}")
        run("pr_04_clinic_clean_feature", use_llm=False, llm_client=lambda s, u: called.append(1) or "{}")
        assert called == []

    def test_llm_findings_are_filtered_and_merged(self):
        captured = {}

        def fake(system, user):
            captured["system"], captured["user"] = system, user
            return {"findings": [
                # New logic issue on a real added line -> kept as source="llm".
                {"path": "denticare_ops/scheduling.py", "line": 60, "severity": "medium", "category": "logic",
                 "title": "Slots ignore lunch break", "explanation": "No lunch-break handling in slot generation.",
                 "suggested_fix": "Exclude the lunch window.", "confidence": 0.7, "risk_area": None},
                # Line outside the diff -> dropped.
                {"path": "denticare_ops/scheduling.py", "line": 3, "severity": "high", "category": "bug",
                 "title": "Bad import", "explanation": "Outside the diff entirely.", "suggested_fix": "n/a",
                 "confidence": 0.9},
                # Style nitpick -> suppressed by profile noise rules.
                {"path": "denticare_ops/scheduling.py", "line": 61, "severity": "low", "category": "bug",
                 "title": "Line too long", "explanation": "Formatting nit on this line.", "suggested_fix": "wrap",
                 "confidence": 0.9, "label": "line_length"},
                # Low confidence -> below profile threshold.
                {"path": "denticare_ops/scheduling.py", "line": 62, "severity": "low", "category": "bug",
                 "title": "Maybe wrong", "explanation": "Speculative guess here.", "suggested_fix": "check",
                 "confidence": 0.3},
            ]}

        _, _, findings = run("pr_04_clinic_clean_feature", llm_client=fake)
        assert [(f.line, f.source, f.title) for f in findings] == [(60, "llm", "Slots ignore lunch break")]
        assert "modern_denticare_clinic_ops" in captured["system"]
        assert "Formatting" in captured["system"] or "formatting" in captured["system"]
        assert "find_open_slots" in captured["user"] and ">    30 |" in captured["user"]

    def test_llm_confirmation_upgrades_static_to_hybrid(self):
        def fake(system, user):
            assert '"line": 52' in user  # static findings are passed to the LLM
            return LLMReview.model_validate({"findings": [{
                "path": "denticare_ops/appointments.py", "line": 52, "severity": "critical", "category": "security",
                "title": "SQL injection in date search", "explanation": "status is attacker-controlled via query string.",
                "suggested_fix": "Use placeholders.", "confidence": 0.99,
                "risk_area": "sql_injection_input_validation", "confirms_static": True}]})

        _, static, findings = run("pr_01_clinic_sqli", llm_client=fake)
        hit = [f for f in findings if f.line == 52]
        assert len(hit) == 1 and hit[0].source == "hybrid" and hit[0].confidence == 0.99
        assert "attacker-controlled" in hit[0].explanation

    def test_prompt_contains_context_and_profile(self):
        meta, diff, repo = load("pr_02_clinic_missing_auth")
        ctx = ContextExtractor(repo).for_diff(diff)
        system, user = build_prompts(ctx, PROFILE, [])
        assert "Unauthorized record update/delete" in system
        assert "diagnosis" in system  # out-of-scope guard
        assert "Full source of `InventoryService.adjust_quantity`" in user
