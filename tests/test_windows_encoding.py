"""Regression tests for Windows (cp1252) console/file encoding issues."""

from __future__ import annotations

import ast
import io
import os
import subprocess
import sys
from pathlib import Path

import pytest

from pr_reviewer._console import ensure_utf8_stdio

ROOT = Path(__file__).resolve().parent.parent
TEXT_IO_CALLS = {"read_text", "write_text", "open"}


def _calls_missing_encoding(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        if name not in TEXT_IO_CALLS:
            continue
        kws = {k.arg for k in node.keywords}
        if "encoding" in kws:
            continue
        mode_args = [a for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
        mode = next((k.value.value for k in node.keywords if k.arg == "mode" and isinstance(k.value, ast.Constant)), "")
        if any("b" in a.value for a in mode_args) or "b" in str(mode):
            continue  # binary mode
        if name == "open" and isinstance(node.func, ast.Attribute) and node.func.attr == "open" \
                and isinstance(node.func.value, ast.Call) and getattr(node.func.value.func, "attr", "") == "open":
            continue
        bad.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    return bad


@pytest.mark.parametrize("path", sorted([*ROOT.glob("pr_reviewer/*.py"), *ROOT.glob("tests/*.py")]),
                         ids=lambda p: p.name)
def test_text_io_always_names_an_encoding(path):
    # Calls inside string literals (e.g. synthetic source in tests) are not AST calls, so they don't count.
    assert _calls_missing_encoding(path) == []


def test_ensure_utf8_stdio_reconfigures_legacy_streams(monkeypatch):
    raw = io.BytesIO()
    legacy = io.TextIOWrapper(raw, encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", legacy)
    ensure_utf8_stdio()
    print("\U0001f534 Request Changes \u2192 verifier")
    sys.stdout.flush()
    assert raw.getvalue().decode("utf-8") == "\U0001f534 Request Changes \u2192 verifier\n"


def test_ensure_utf8_stdio_ignores_streams_without_reconfigure(monkeypatch):
    class Plain:
        encoding = "cp1252"

        def write(self, s):
            return len(s)

    monkeypatch.setattr(sys, "stdout", Plain())
    ensure_utf8_stdio()  # must not raise


def test_cli_output_survives_cp1252_console(tmp_path):
    md = tmp_path / "summary.md"
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0", "PYTHONPATH": str(ROOT)}
    proc = subprocess.run(
        [sys.executable, "-m", "pr_reviewer.cli", "review", "--fixture", "pr_02_clinic_missing_auth",
         "--markdown", str(md)],
        capture_output=True, cwd=tmp_path, env=env, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    out = proc.stdout.decode("utf-8")
    assert "Decision: REQUEST CHANGES" in out and "\u00b7" in out
    assert md.read_text(encoding="utf-8").startswith("## \U0001f534 PR review")
