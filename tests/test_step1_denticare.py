"""Step 1 tests: profile, diff parser, context extractor for Modern Denticare."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from pr_reviewer.context import ContextExtractor, find_symbols
from pr_reviewer.diff_parser import (
    DiffParseError,
    is_valid_inline_target,
    parse_diff_file,
    parse_unified_diff,
)
from pr_reviewer.profiles import PROFILES_DIR, ReviewProfile, RiskCategory, load_profile

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures" / "sample_prs"
PR_IDS = sorted(p.name for p in FIXTURES.iterdir() if p.is_dir())


def load_pr(pr_id: str):
    d = FIXTURES / pr_id
    meta = json.loads((d / "metadata.json").read_text(encoding="utf-8"))
    return d, meta, parse_diff_file(d / meta["diff_file"])


# ---------------------------------------------------------------- profile


class TestProfile:
    def test_loads_by_name(self):
        p = load_profile("modern_denticare")
        assert p.domain_name == "modern_denticare_clinic_ops"
        assert p.version == "1.0.0"

    def test_loads_by_path(self):
        p = load_profile(PROFILES_DIR / "modern_denticare.json")
        assert p.domain_name == "modern_denticare_clinic_ops"

    def test_covers_all_required_risk_areas(self):
        p = load_profile("modern_denticare")
        assert p.categories == set(RiskCategory) - {RiskCategory.NETWORK_CALL_RESILIENCE}
        assert {a.id for a in p.risk_areas} >= {
            "sql_input_validation",
            "unauthorized_record_mutation",
            "silent_exception_swallowing",
            "hardcoded_credentials",
            "unsafe_file_command_execution",
            "off_by_one_none_bugs",
        }

    def test_no_diagnosis_scope(self):
        p = load_profile("modern_denticare")
        assert any("diagnosis" in s for s in p.out_of_scope)

    def test_noise_suppression_drops_style_but_never_risk(self):
        p = load_profile("modern_denticare")
        for noise in ("formatting", "whitespace", "naming", "import_order"):
            assert p.is_suppressed(noise)
        for cat in RiskCategory:
            assert not p.is_suppressed(cat.value)

    def test_pattern_hints_compile_and_match(self):
        import re

        p = load_profile("modern_denticare")
        sql = p.risk_area("sql_input_validation")
        assert any(re.search(h, 'cur.execute(f"SELECT * FROM x WHERE id={i}")') for h in sql.pattern_hints)
        secrets = p.risk_area("hardcoded_credentials")
        assert any(re.search(h, 'SMS_API_KEY = "abcd1234efgh"') for h in secrets.pattern_hints)

    def _base(self) -> dict:
        return json.loads((PROFILES_DIR / "modern_denticare.json").read_text(encoding="utf-8"))

    def test_rejects_unknown_fields(self):
        data = self._base() | {"surprise": True}
        with pytest.raises(ValidationError):
            ReviewProfile.model_validate(data)

    def test_rejects_bad_domain_name(self):
        data = self._base() | {"domain_name": "Modern Denticare!"}
        with pytest.raises(ValidationError):
            ReviewProfile.model_validate(data)

    def test_rejects_unknown_risk_category(self):
        data = self._base()
        data["risk_areas"][0]["category"] = "diagnosis_accuracy"
        with pytest.raises(ValidationError):
            ReviewProfile.model_validate(data)

    def test_rejects_duplicate_risk_ids(self):
        data = self._base()
        data["risk_areas"].append(data["risk_areas"][0])
        with pytest.raises(ValidationError, match="duplicate"):
            ReviewProfile.model_validate(data)

    def test_rejects_invalid_regex(self):
        data = self._base()
        data["risk_areas"][0]["pattern_hints"] = ["(unclosed"]
        with pytest.raises(ValidationError):
            ReviewProfile.model_validate(data)

    def test_rejects_empty_risk_areas(self):
        data = self._base() | {"risk_areas": []}
        with pytest.raises(ValidationError):
            ReviewProfile.model_validate(data)


# ---------------------------------------------------------------- fixtures


@pytest.mark.parametrize("pr_id", PR_IDS)
def test_fixture_integrity(pr_id):
    d, meta, diff = load_pr(pr_id)
    assert meta["id"] == pr_id
    assert meta["profile"] == "modern_denticare"
    assert sorted(diff.paths) == sorted(meta["changed_files"])
    assert meta["planted_bug_count"] == len(meta["planted_bugs"])
    assert meta["expected_clean"] is (meta["planted_bug_count"] == 0)
    valid_cats = {c.value for c in RiskCategory}
    for f in diff.files:
        src = (d / meta["repo_dir"] / f.path).read_text(encoding="utf-8").splitlines()
        # Every RIGHT-side line in the diff must match the repo snapshot verbatim.
        for ln in f.lines:
            if ln.new_line is not None:
                assert src[ln.new_line - 1] == ln.content, (f.path, ln.new_line)
    for bug in meta["planted_bugs"]:
        assert bug["category"] in valid_cats
        assert is_valid_inline_target(diff, bug["path"], bug["line"], bug["side"]), bug["id"]
        line = diff.file(bug["path"]).find_line(bug["line"], "RIGHT")
        assert line.kind == "added" and bug["anchor"] in line.content


def test_fixture_bug_counts():
    counts = {pid: load_pr(pid)[1]["planted_bug_count"] for pid in PR_IDS}
    assert len(counts) >= 8
    assert counts["pr_04_clinic_clean_feature"] == 0
    assert all(counts[p] > 0 for p in ("pr_01_clinic_sqli", "pr_02_clinic_missing_auth",
                                       "pr_03_clinic_logic_silent_fail"))


# ---------------------------------------------------------------- diff parser

MULTI = """\
diff --git a/app/a.py b/app/a.py
index 1111111..2222222 100644
--- a/app/a.py
+++ b/app/a.py
@@ -1,4 +1,5 @@
 import os
+import sys
 
 def f():
     return 1
@@ -10,3 +11,3 @@ def g():
     x = 1
-    y = 2
+    y = 3
     return x + y
diff --git a/app/new.py b/app/new.py
new file mode 100644
index 0000000..3333333
--- /dev/null
+++ b/app/new.py
@@ -0,0 +1,2 @@
+A = 1
+B = 2
\\ No newline at end of file
diff --git a/app/old.py b/app/old.py
deleted file mode 100644
index 4444444..0000000
--- a/app/old.py
+++ /dev/null
@@ -1,2 +0,0 @@
--- this line starts with three dashes
-x = 1
"""


class TestDiffParser:
    def test_multi_file_status(self):
        diff = parse_unified_diff(MULTI)
        assert diff.paths == ["app/a.py", "app/new.py", "app/old.py"]
        assert [f.status for f in diff.files] == ["modified", "added", "deleted"]
        assert diff.file("app/new.py").old_path is None
        assert diff.file("app/old.py").new_path is None

    def test_multi_hunk_line_numbers(self):
        f = parse_unified_diff(MULTI).file("app/a.py")
        assert len(f.hunks) == 2
        h1, h2 = f.hunks
        assert (h1.old_start, h1.old_count, h1.new_start, h1.new_count) == (1, 4, 1, 5)
        assert (h2.old_start, h2.old_count, h2.new_start, h2.new_count) == (10, 3, 11, 3)
        assert h2.section_header == "def g():"
        added = h1.added[0]
        assert (added.content, added.new_line, added.old_line, added.side) == ("import sys", 2, None, "RIGHT")
        # Context after the insertion is shifted by one on the new side.
        ctx = h1.lines[2]
        assert (ctx.kind, ctx.old_line, ctx.new_line) == ("context", 2, 3)
        removed = h2.removed[0]
        assert (removed.content, removed.old_line, removed.new_line, removed.side) == ("    y = 2", 11, None, "LEFT")
        assert h2.added[0].new_line == 12
        assert f.additions == 2 and f.deletions == 1

    def test_diff_positions_count_later_hunk_headers(self):
        f = parse_unified_diff(MULTI).file("app/a.py")
        h1, h2 = f.hunks
        assert [ln.diff_position for ln in h1.lines] == [1, 2, 3, 4, 5]
        assert h2.header_position == 6
        assert [ln.diff_position for ln in h2.lines] == [7, 8, 9, 10]

    def test_new_and_deleted_files(self):
        diff = parse_unified_diff(MULTI)
        new = diff.file("app/new.py")
        assert [ln.new_line for ln in new.lines] == [1, 2]
        assert new.lines[-1].no_newline_at_eof
        old = diff.file("app/old.py")
        # A removed line whose content starts with "--" must not be read as a header.
        assert [ln.content for ln in old.lines] == ["-- this line starts with three dashes", "x = 1"]
        assert all(ln.side == "LEFT" for ln in old.lines)

    def test_is_valid_inline_target(self):
        diff = parse_unified_diff(MULTI)
        # Added line, RIGHT side.
        assert is_valid_inline_target(diff, "app/a.py", 2, "RIGHT")
        # Context line: valid on RIGHT by new number and LEFT by old number.
        assert is_valid_inline_target(diff, "app/a.py", 3, "RIGHT")
        assert is_valid_inline_target(diff, "app/a.py", 2, "LEFT")
        # Removed line only valid on LEFT.
        assert is_valid_inline_target(diff, "app/a.py", 11, "LEFT")
        assert not is_valid_inline_target(diff, "app/a.py", 13, "LEFT")
        # Lines between hunks are not in the diff.
        assert not is_valid_inline_target(diff, "app/a.py", 8, "RIGHT")
        # Unknown file, bad side, nonsense line.
        assert not is_valid_inline_target(diff, "app/missing.py", 2, "RIGHT")
        assert not is_valid_inline_target(diff, "app/a.py", 2, "MIDDLE")  # type: ignore[arg-type]
        assert not is_valid_inline_target(diff, "app/a.py", 0, "RIGHT")
        # Deleted file: no RIGHT targets.
        assert not is_valid_inline_target(diff, "app/old.py", 1, "RIGHT")
        assert is_valid_inline_target(diff, "app/old.py", 1, "LEFT")
        # Method form on ParsedDiff and FileDiff.
        assert diff.is_valid_inline_target("app/new.py", 2)
        assert is_valid_inline_target(diff.file("app/new.py"), "app/new.py", 1, "RIGHT")

    def test_hunk_count_mismatch_raises(self):
        bad = "--- a/x.py\n+++ b/x.py\n@@ -1,2 +1,2 @@\n x\n+y\n+z\n"
        with pytest.raises(DiffParseError):
            parse_unified_diff(bad)

    def test_plain_unified_diff_without_git_header(self):
        text = "--- a/x.py\n+++ b/x.py\n@@ -5 +5 @@\n-a\n+b\n"
        f = parse_unified_diff(text).file("x.py")
        assert f.hunks[0].old_count == 1 and f.hunks[0].new_count == 1
        assert is_valid_inline_target(f, "x.py", 5, "RIGHT")
        assert is_valid_inline_target(f, "x.py", 5, "LEFT")

    def test_fixture_multi_hunk_pr03(self):
        _, _, diff = load_pr("pr_03_clinic_logic_silent_fail")
        f = diff.file("denticare_ops/stock.py")
        assert len(f.hunks) == 2
        h1, h2 = f.hunks
        assert (h1.old_start, h1.old_count, h1.new_start, h1.new_count) == (33, 8, 33, 12)
        assert (h2.old_start, h2.old_count, h2.new_start, h2.new_count) == (65, 3, 69, 18)
        assert h1.changed_new_lines == [36, 37, 38, 39, 40, 41]
        assert [ln.old_line for ln in h1.removed] == [36, 37]
        assert h2.added[-1].content.strip() == "pass" and h2.added[-1].new_line == 86
        # The gap between hunks (e.g. reorder_needed) is not commentable.
        assert not is_valid_inline_target(diff, "denticare_ops/stock.py", 55, "RIGHT")

    def test_fixture_pr01_single_hunk_append(self):
        _, _, diff = load_pr("pr_01_clinic_sqli")
        f = diff.file("denticare_ops/appointments.py")
        assert f.status == "modified" and len(f.hunks) == 1 and f.deletions == 0


# ---------------------------------------------------------------- context


class TestContext:
    def test_pr03_enclosing_function_and_class(self):
        d, meta, diff = load_pr("pr_03_clinic_logic_silent_fail")
        ex = ContextExtractor(d / meta["repo_dir"], window=3)
        c1, c2 = ex.for_file(diff.file("denticare_ops/stock.py"))
        assert c1.enclosing_qualnames == ["StockLedger", "StockLedger.consume"]
        assert c1.innermost.kind == "function"
        assert c1.innermost.signature.startswith("def consume(")
        assert c1.touched_qualnames == ["StockLedger.consume"]
        assert c2.enclosing_qualnames == ["BillingUpdater"]
        assert c2.touched_qualnames == ["BillingUpdater.bill_consumables"]

    def test_surrounding_window_bounds_and_marks(self):
        d, meta, diff = load_pr("pr_03_clinic_logic_silent_fail")
        ex = ContextExtractor(d / meta["repo_dir"], window=3)
        c1 = ex.for_file(diff.file("denticare_ops/stock.py"))[0]
        assert (c1.start_line, c1.end_line) == (33, 44)
        assert (c1.window_start, c1.window_end) == (30, 47)
        nums = [ln.number for ln in c1.surrounding]
        assert nums == list(range(30, 48))
        assert [ln.number for ln in c1.surrounding if ln.changed] == [36, 37, 38, 39, 40, 41]
        rendered = c1.render()
        assert "scope: StockLedger > StockLedger.consume" in rendered
        assert ">    36 |         for idx in range(len(items) + 1):" in rendered

    def test_window_clamped_at_file_end(self):
        d, meta, diff = load_pr("pr_03_clinic_logic_silent_fail")
        ex = ContextExtractor(d / meta["repo_dir"], window=50)
        c2 = ex.for_file(diff.file("denticare_ops/stock.py"))[1]
        total = len((d / "repo/denticare_ops/stock.py").read_text(encoding="utf-8").splitlines())
        assert c2.window_end == total and c2.window_start == 19

    def test_module_level_function_pr01(self):
        d, meta, diff = load_pr("pr_01_clinic_sqli")
        ctx = ContextExtractor(d / meta["repo_dir"]).for_diff(diff)[0]
        # The hunk spans a method and a module-level function, so no single
        # enclosing scope, but both touched symbols are reported.
        assert ctx.enclosing == []
        assert ctx.touched_qualnames == [
            "AppointmentRepository.find_by_date",
            "search_patient_records",
        ]

    def test_pr02_touches_both_services(self):
        d, meta, diff = load_pr("pr_02_clinic_missing_auth")
        ctx = ContextExtractor(d / meta["repo_dir"]).for_diff(diff)
        touched = [q for c in ctx for q in c.touched_qualnames]
        assert "MaintenanceService.delete_record" in touched
        assert "InventoryService.adjust_quantity" in touched

    def test_pr04_clean_feature_module_function(self):
        d, meta, diff = load_pr("pr_04_clinic_clean_feature")
        ctx = ContextExtractor(d / meta["repo_dir"]).for_diff(diff)
        assert "find_open_slots" in [q for c in ctx for q in c.touched_qualnames]

    def test_missing_source_and_path_escape(self, tmp_path):
        diff = parse_unified_diff("--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n")
        ctx = ContextExtractor(tmp_path).for_diff(diff)[0]
        assert ctx.source_available is False and ctx.surrounding == []

    def test_decorators_and_nested_symbols(self):
        src = (
            "class A:\n"
            "    @staticmethod\n"
            "    def m():\n"
            "        def inner():\n"
            "            return 1\n"
            "        return inner()\n"
            "\n"
            "async def top():\n"
            "    pass\n"
        )
        syms = {s.qualname: s for s in find_symbols(src, "x.py")}
        assert syms["A.m"].start_line == 2 and syms["A.m"].def_line == 3
        assert syms["A.m.inner"].depth == 2
        assert syms["top"].kind == "async_function"

    def test_fallback_for_non_python(self):
        src = "function a() {\n  return 1;\n}\nfunction b() {\n  x();\n}\n"
        syms = {s.qualname: s for s in find_symbols(src, "x.js")}
        assert set(syms) == {"a", "b"}
        assert syms["b"].contains(5)
