"""Stage 1: deterministic static checks on changed lines.

Every check walks the *post-change* Python AST of a touched file, but a
finding is only emitted when the offending node sits on a line the PR
actually added (RIGHT side). Pre-existing problems in untouched code are out
of scope for a PR review. When source is unavailable or not Python, a regex
fallback runs over the added lines using the profile's ``pattern_hints``.

Checks (each gated by the profile's risk areas):

* SQL built with f-strings, ``%`` formatting, ``.format()`` or ``+``
* hardcoded secrets / tokens / credential-bearing URLs
* ``subprocess(..., shell=True)``, ``os.system``, ``eval``/``exec``,
  unsafe deserialisation (``pickle``, ``yaml.load``)
* broad/bare ``except`` whose body silently discards the error
* file paths built from function parameters without sanitising, and
  archive ``extractall`` without a filter
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

from pr_reviewer.diff_parser import FileDiff, ParsedDiff
from pr_reviewer.models import RISK_TO_FINDING_CATEGORY, Finding, Severity, make_finding_id
from pr_reviewer.profiles import ReviewProfile, RiskCategory

SQL_RE = re.compile(
    r"(?is)\bselect\b.+\bfrom\b|\binsert\s+into\b|\bupdate\s+\w+\s+set\b|\bdelete\s+from\b"
    r"|\bwhere\b\s+[\w.()]+\s*(=|like|in\b|<|>)"
)
SECRET_NAME_RE = re.compile(
    r"(?i)(passw(or)?d|passwd|pwd|secret|api_?key|apikey|auth_?token|access_?token|token|"
    r"access_?key|private_?key|client_?secret|credentials?)$|^(db|database)_?url$"
)
SECRET_VALUE_RE = [
    re.compile(r"sk_(live|test)_[0-9A-Za-z]{8,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
    re.compile(r"gh[pousr]_[0-9A-Za-z]{20,}"),
    re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"\w+://[^/\s:@]+:[^@\s/]+@"),
]
PLACEHOLDER_RE = re.compile(r"^(\*+|x+|<.*>|\$\{.*\}|your[_-].*|changeme_in_env|example|dummy|test|none|null)$", re.I)
SHELL_FUNCS = {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output",
               "subprocess.check_call", "subprocess.getoutput", "subprocess.getstatusoutput"}
OS_SHELL_FUNCS = {"os.system", "os.popen", "commands.getoutput"}
DESERIALISE_FUNCS = {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads", "shelve.open",
                     "dill.load", "dill.loads"}
FILE_SINKS = {"open", "io.open", "Path", "pathlib.Path", "os.remove", "os.unlink", "shutil.rmtree",
              "shutil.copy", "shutil.move", "send_file", "os.path.join"}
PATH_SANITISERS = {"basename", "secure_filename", "is_relative_to", "realpath", "commonpath",
                   "resolve", "normpath", "relative_to"}
HTTP_NO_DEFAULT_TIMEOUT = {f"requests.{v}" for v in ("get", "post", "put", "patch", "delete", "head", "options", "request")}
LLM_CALL_SUFFIXES = (".messages.create", ".messages.parse", ".messages.stream", ".chat.completions.create",
                     ".responses.create", ".completions.create")
CRITICAL_OP_ATTRS = {"execute", "executemany", "executescript", "commit", "save", "write", "update",
                     "delete", "insert", "add_line", "flush", "send", "post", "charge", "refund"}


# --------------------------------------------------------------------------
# small AST helpers (shared with auditor.py)
# --------------------------------------------------------------------------

def dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted_name(node.func)
    return ""


def static_text(node: ast.AST) -> str | None:
    """Best-effort literal text of a string-building expression."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        left = static_text(node.left)
        right = static_text(node.right) if isinstance(node.op, ast.Add) else None
        return (left or "") + (right or "") if (left or right) else None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return static_text(node.func.value)
    return None


def is_sql_text(text: str | None) -> bool:
    return bool(text and SQL_RE.search(text))


def names_in(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _is_dynamic(node: ast.AST) -> bool:
    return not (isinstance(node, ast.Constant) or (isinstance(node, ast.Tuple) and all(isinstance(e, ast.Constant) for e in node.elts)))


@dataclass
class SqlInterpolation:
    node: ast.AST
    kind: str  # fstring | percent | format | concat
    report_line: int
    names: set[str] = field(default_factory=set)


def iter_sql_interpolations(tree: ast.AST) -> Iterator[SqlInterpolation]:
    """Yield string-building expressions that produce SQL from dynamic values."""
    seen: set[int] = set()
    for node in ast.walk(tree):
        if id(node) in seen:
            continue
        if isinstance(node, ast.JoinedStr):
            dyn = [v for v in node.values if isinstance(v, ast.FormattedValue)]
            if dyn and is_sql_text(static_text(node)):
                yield SqlInterpolation(node, "fstring", node.lineno, set().union(*(names_in(v) for v in dyn)))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            text = static_text(node.left)
            if is_sql_text(text) and "%" in (text or "") and _is_dynamic(node.right):
                yield SqlInterpolation(node, "percent", node.right.lineno, names_in(node.right))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            args = [*node.args, *(k.value for k in node.keywords)]
            if is_sql_text(static_text(node.func.value)) and any(_is_dynamic(a) for a in args):
                yield SqlInterpolation(node, "format", node.lineno, set().union(set(), *(names_in(a) for a in args)))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            parts = _flatten_add(node)
            if any(is_sql_text(static_text(p)) for p in parts) and any(
                not isinstance(p, (ast.Constant, ast.JoinedStr)) for p in parts
            ):
                for sub in ast.walk(node):
                    if isinstance(sub, ast.BinOp):
                        seen.add(id(sub))
                dyn = [p for p in parts if not isinstance(p, ast.Constant)]
                line = min(getattr(p, "lineno", node.lineno) for p in dyn)
                yield SqlInterpolation(node, "concat", line, set().union(*(names_in(p) for p in dyn)))


def _flatten_add(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _flatten_add(node.left) + _flatten_add(node.right)
    return [node]


def parent_map(tree: ast.AST) -> dict[int, ast.AST]:
    parents: dict[int, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
    return parents


# --------------------------------------------------------------------------
# Checker
# --------------------------------------------------------------------------

class _FileChecker:
    def __init__(self, path: str, source_lines: list[str], added: set[int], profile: ReviewProfile) -> None:
        self.path = path
        self.lines = source_lines
        self.added = added
        self.profile = profile
        self.enabled = {a.category for a in profile.risk_areas}
        self.findings: dict[tuple[int, str], Finding] = {}

    # -- utilities --------------------------------------------------------
    def _target_line(self, preferred: int, node: ast.AST | None = None) -> int | None:
        if preferred in self.added:
            return preferred
        if node is not None:
            start = getattr(node, "lineno", preferred)
            end = getattr(node, "end_lineno", start) or start
            for n in range(start, end + 1):
                if n in self.added:
                    return n
        return None

    def _severity(self, category: RiskCategory, override: Severity | None = None) -> Severity:
        if override:
            return override
        for area in self.profile.risk_areas:
            if area.category == category:
                return area.severity.value  # type: ignore[return-value]
        return "medium"

    def add(self, *, category: RiskCategory, detector: str, line: int, title: str, explanation: str,
            fix: str, confidence: float, severity: Severity | None = None) -> None:
        if category not in self.enabled:
            return
        key = (line, category.value)
        if key in self.findings and self.findings[key].confidence >= confidence:
            return
        self.findings[key] = Finding(
            finding_id=make_finding_id(detector, self.path, line),
            path=self.path, line=line, side="RIGHT",
            severity=self._severity(category, severity),
            category=RISK_TO_FINDING_CATEGORY[category.value],
            source="static", title=title, explanation=explanation, suggested_fix=fix,
            confidence=confidence,
            evidence_snippet=self.lines[line - 1].strip() if 0 < line <= len(self.lines) else "",
            risk_area=category.value, detector=detector,
        )

    # -- AST checks -------------------------------------------------------
    def run_ast(self, tree: ast.AST) -> None:
        self._check_sql(tree)
        self._check_secrets(tree)
        self._check_exec(tree)
        self._check_except(tree)
        self._check_paths(tree)
        self._check_network(tree)

    def _check_sql(self, tree: ast.AST) -> None:
        labels = {"fstring": "f-string", "percent": "% formatting", "format": "str.format()", "concat": "string concatenation"}
        for hit in iter_sql_interpolations(tree):
            line = self._target_line(hit.report_line, hit.node)
            if line is None:
                continue
            vars_ = ", ".join(sorted(hit.names)) or "dynamic values"
            self.add(
                category=RiskCategory.SQL_INJECTION_INPUT_VALIDATION, detector=f"static.sql_{hit.kind}", line=line,
                title=f"SQL built with {labels[hit.kind]}",
                explanation=(f"SQL text is assembled with {labels[hit.kind]} from {vars_}. Any caller-controlled "
                             "value can change the query (SQL injection), exposing or altering clinic records."),
                fix="Use a constant SQL string with `?`/`%s` placeholders and pass values as the params tuple to execute().",
                confidence=0.95,
            )

    def _secret_value(self, value: ast.AST) -> str | None:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            v = value.value
            if len(v) >= 6 and not PLACEHOLDER_RE.match(v) and " " not in v.strip():
                return v
        return None

    def _check_secrets(self, tree: ast.AST) -> None:
        def report(line: int, name: str, node: ast.AST) -> None:
            target = self._target_line(line, node)
            if target is None:
                return
            self.add(
                category=RiskCategory.HARDCODED_SECRETS, detector="static.hardcoded_secret", line=target,
                title=f"Hardcoded credential in `{name}`",
                explanation="A secret value is committed to source. Anyone with repository access (or a leaked "
                            "build artefact) can use it against clinic systems; rotation needs a code change.",
                fix="Load it from the environment or a secrets manager (e.g. os.environ['NAME']) and rotate the exposed value.",
                confidence=0.9,
            )

        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                value = node.value
                if value is None:
                    continue
                for t in targets:
                    name = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else ""
                    if name and SECRET_NAME_RE.search(name) and self._secret_value(value):
                        report(node.lineno, name, node)
            elif isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg and SECRET_NAME_RE.search(kw.arg) and self._secret_value(kw.value):
                        report(kw.value.lineno, kw.arg, kw.value)
            elif isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if isinstance(k, ast.Constant) and isinstance(k.value, str) and SECRET_NAME_RE.search(k.value) \
                            and self._secret_value(v):
                        report(v.lineno, k.value, v)
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if any(p.search(node.value) for p in SECRET_VALUE_RE):
                    report(node.lineno, "string literal", node)

    def _check_exec(self, tree: ast.AST) -> None:
        cat = RiskCategory.UNSAFE_FILE_COMMAND_EXECUTION
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = dotted_name(node.func)
            line = self._target_line(node.lineno, node)
            if line is None:
                continue
            shell = any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                        for kw in node.keywords)
            if name in SHELL_FUNCS and shell:
                self.add(category=cat, detector="static.subprocess_shell", line=line,
                         title="subprocess called with shell=True",
                         explanation="shell=True runs the command through /bin/sh; any interpolated value "
                                     "(file names, patient/export identifiers) can inject extra commands.",
                         fix="Pass an argument list with shell=False (the default) and validate each argument.",
                         confidence=0.9 if any(_is_dynamic(a) for a in node.args) else 0.75)
            elif name in OS_SHELL_FUNCS:
                self.add(category=cat, detector="static.os_system", line=line,
                         title=f"Shell command via {name}()",
                         explanation=f"{name}() always invokes a shell, so dynamic input can inject commands.",
                         fix="Use subprocess.run([...], check=True) with an argument list.",
                         confidence=0.9 if any(_is_dynamic(a) for a in node.args) else 0.7)
            elif name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                self.add(category=cat, detector="static.eval_exec", line=line,
                         title=f"Use of {name.split('.')[-1]}()",
                         explanation="eval/exec executes arbitrary Python; with any external input this is remote code execution.",
                         fix="Replace with explicit parsing (json.loads, ast.literal_eval, or a lookup table).",
                         confidence=0.9)
            elif name in DESERIALISE_FUNCS or (name in {"yaml.load", "yaml.load_all"} and not any(
                    kw.arg == "Loader" and "Safe" in dotted_name(kw.value) for kw in node.keywords)):
                self.add(category=cat, detector="static.unsafe_deserialise", line=line,
                         title=f"Unsafe deserialisation with {name}()",
                         explanation="Deserialising untrusted data with this API can execute arbitrary code.",
                         fix="Use json, or yaml.safe_load, and validate the result with a schema.",
                         confidence=0.85, severity="high")

    def _check_except(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            critical_ops = sorted({
                n.func.attr for stmt in node.body for n in ast.walk(stmt)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in CRITICAL_OP_ATTRS
            })
            for handler in node.handlers:
                broad = handler.type is None or any(
                    dotted_name(t) in {"Exception", "BaseException"}
                    for t in (handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type])
                )
                if not broad or not _is_silent(handler.body):
                    continue
                line = self._target_line(handler.lineno, handler)
                if line is None:
                    continue
                kind = "bare `except:`" if handler.type is None else f"`except {dotted_name(handler.type)}`"
                if critical_ops:
                    explanation = (f"{kind} discards every error raised while running {', '.join(critical_ops)}(). "
                                   "A failed stock/billing write will look successful, leaving records partially "
                                   "updated with nothing logged.")
                    conf, sev = 0.95, None
                else:
                    explanation = f"{kind} silently discards all errors, hiding failures from staff and logs."
                    conf, sev = 0.7, "medium"
                self.add(category=RiskCategory.SILENT_EXCEPTION_SWALLOWING, detector="static.silent_except",
                         line=line, title="Exception silently swallowed", explanation=explanation,
                         fix="Catch the specific exception, log it with context (logger.exception), roll back the "
                             "transaction, and re-raise or return an explicit failure.",
                         confidence=conf, severity=sev)  # type: ignore[arg-type]

    def _check_paths(self, tree: ast.AST) -> None:
        cat = RiskCategory.UNSAFE_FILE_COMMAND_EXECUTION
        for func in ast.walk(tree):
            if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            params = {a.arg for a in [*func.args.posonlyargs, *func.args.args, *func.args.kwonlyargs]} - {"self", "cls"}
            body_names = {dotted_name(n).split(".")[-1] for n in ast.walk(func) if isinstance(n, (ast.Call, ast.Attribute))}
            sanitised = bool(body_names & PATH_SANITISERS)
            for node in ast.walk(func):
                if isinstance(node, ast.Call):
                    name = dotted_name(node.func)
                    if name.endswith("extractall") and not any(kw.arg == "filter" for kw in node.keywords):
                        line = self._target_line(node.lineno, node)
                        if line:
                            self.add(category=cat, detector="static.archive_extractall", line=line,
                                     title="Archive extracted without path filtering",
                                     explanation="extractall() trusts member paths, so a crafted archive can write outside the target directory (zip-slip).",
                                     fix="Use tarfile's filter='data' (or validate every member path) before extracting.",
                                     confidence=0.8, severity="high")
                        continue
                    if name not in FILE_SINKS or sanitised or not node.args:
                        continue
                    # Traversal needs an untrusted segment combined with a trusted base
                    # (join(base, name), f"{base}/{name}", base + name). A whole path
                    # handed over as-is (open(path)) is the caller's choice, not traversal.
                    composed: set[str] = set()
                    for i, a in enumerate(node.args):
                        if isinstance(a, (ast.JoinedStr, ast.BinOp)) or (i > 0 and len(node.args) > 1):
                            composed |= names_in(a)
                    tainted = composed & params
                    if not tainted:
                        continue
                    line = self._target_line(node.lineno, node)
                    if line is None:
                        continue
                    self.add(category=cat, detector="static.unsafe_path", line=line,
                             title="File path built from unvalidated input",
                             explanation=f"{name}() receives a path derived from parameter(s) {', '.join(sorted(tainted))} "
                                         "with no basename/resolve check, allowing path traversal (e.g. '../../').",
                             fix="Normalise with Path(base, name).resolve() and verify is_relative_to(base), or use os.path.basename / an allow-list.",
                             confidence=0.75, severity="high")

    def _check_network(self, tree: ast.AST) -> None:
        cat = RiskCategory.NETWORK_CALL_RESILIENCE
        if cat not in self.enabled:
            return
        in_try: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Try) and node.handlers:
                for stmt in node.body:
                    in_try.update(id(n) for n in ast.walk(stmt))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = dotted_name(node.func)
            kw = {k.arg for k in node.keywords}
            line = self._target_line(node.lineno, node)
            if line is None:
                continue
            if (name in HTTP_NO_DEFAULT_TIMEOUT or name.endswith("urlopen")) and "timeout" not in kw \
                    and None not in kw:
                self.add(category=cat, detector="static.http_no_timeout", line=line,
                         title=f"{name}() without a timeout",
                         explanation=f"{name}() has no default timeout, so a slow or unresponsive server can hang "
                                     "this worker indefinitely.",
                         fix="Pass an explicit timeout (e.g. timeout=10) and handle the timeout exception.",
                         confidence=0.85)
            elif name.endswith(LLM_CALL_SUFFIXES) and id(node) not in in_try:
                self.add(category=cat, detector="static.llm_call_unhandled", line=line,
                         title="LLM API call without error handling",
                         explanation=f"{name}() can fail with rate limits, timeouts or API errors; with no try/except "
                                     "around it, one transient failure crashes the whole job.",
                         fix="Wrap the call, catch the SDK's API/timeout errors, retry with backoff where sensible, "
                             "and set an explicit client timeout.",
                         confidence=0.7, severity="medium")

    # -- regex fallback ---------------------------------------------------
    def run_regex(self, added_lines: Iterable[tuple[int, str]]) -> None:
        for area in self.profile.risk_areas:
            if area.category in (RiskCategory.UNAUTHORIZED_RECORD_MUTATION, RiskCategory.OFF_BY_ONE_NONE_BUGS):
                continue  # semantic-stage concerns; regexes alone are too noisy
            patterns = [re.compile(p) for p in area.pattern_hints]
            for line_no, text in added_lines:
                if any(p.search(text) for p in patterns):
                    self.add(category=area.category, detector=f"static.regex.{area.id}", line=line_no,
                             title=area.title, explanation=f"Added line matches a {area.title.lower()} pattern: {area.description}",
                             fix="Review this line against the profile guidance and refactor to the safe pattern.",
                             confidence=0.6)


def _is_silent(body: list[ast.stmt]) -> bool:
    for stmt in body:
        if isinstance(stmt, (ast.Pass, ast.Continue, ast.Break)):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            continue
        if isinstance(stmt, ast.Return) and (stmt.value is None or isinstance(stmt.value, ast.Constant)):
            continue
        return False
    return True


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def _as_files(diff: ParsedDiff | Iterable[FileDiff]) -> list[FileDiff]:
    return list(diff.files) if isinstance(diff, ParsedDiff) else list(diff)


def check_file(file_diff: FileDiff, source: str | None, profile: ReviewProfile) -> list[Finding]:
    """Run all static checks for one file. ``source`` is the post-change text."""
    if file_diff.status == "deleted" or file_diff.is_binary:
        return []
    added = {ln.new_line: ln.content for ln in file_diff.lines if ln.kind == "added" and ln.new_line}
    if not added:
        return []
    lines = source.splitlines() if source is not None else []
    checker = _FileChecker(file_diff.path, lines, set(added), profile)
    tree = None
    if source is not None and file_diff.path.endswith(".py"):
        try:
            tree = ast.parse(source)
        except SyntaxError:
            tree = None
    if tree is not None:
        checker.run_ast(tree)
    else:
        if not lines:  # no source: evidence comes from the diff itself
            checker.lines = [added.get(i, "") for i in range(1, max(added) + 1)]
        checker.run_regex(sorted(added.items()))
    return list(checker.findings.values())


def run_static_checks(diff: ParsedDiff | Iterable[FileDiff], repo_root: str | Path | None,
                      profile: ReviewProfile) -> list[Finding]:
    """Static stage over every file in the diff. Findings land only on added lines."""
    root = Path(repo_root).resolve() if repo_root is not None else None
    out: list[Finding] = []
    for f in _as_files(diff):
        source = None
        if root is not None:
            full = (root / f.path).resolve()
            if full.is_relative_to(root) and full.is_file():
                source = full.read_text(encoding="utf-8", errors="replace")
        out.extend(check_file(f, source, profile))
    return sorted(out, key=lambda x: (x.path, x.line))
