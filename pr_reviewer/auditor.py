"""Stage 2: semantic audit.

``audit_pr`` takes the parsed diff, per-hunk context (enclosing function /
class source), the active :class:`ReviewProfile` and the stage-1
``static_findings`` and returns the final, de-duplicated list of
:class:`Finding` objects.

Two semantic engines feed it:

1. **Offline heuristics** (always on, deterministic, no network). They read
   the *whole touched function* rather than single lines, which is what
   lets them catch logic bugs the line-level static stage cannot see:
   mutations of protected records without (or after, or behind a bypassable
   ``if``) a role check; loops that index one past the end; ``fetchone()`` /
   ``dict.get()`` results dereferenced without a ``None`` guard; and request
   parameters that reach SQL without validation. They also *enrich* static
   findings with scope and business impact instead of duplicating them.
2. **LLM review** (optional). Used when ``use_llm=True``, ``offline=False``
   and ``ANTHROPIC_API_KEY`` or ``OPENAI_API_KEY`` is set with the matching
   SDK installed (``uv sync --extra llm``). Any failure, missing key or
   missing SDK falls back silently to the offline result; it never raises.

Everything is then filtered so only real diff lines are commented on, noise
categories from the profile are dropped, and the profile's confidence
threshold and comment cap are applied.
"""

from __future__ import annotations

import ast
import json
import logging
import os
import re
import textwrap
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Literal

from pydantic import BaseModel, Field, ValidationError

from pr_reviewer.context import HunkContext, SymbolSpan
from pr_reviewer.diff_parser import FileDiff, ParsedDiff, is_valid_inline_target
from pr_reviewer.models import (
    RISK_TO_FINDING_CATEGORY,
    Finding,
    FindingCategory,
    Severity,
    make_finding_id,
    sort_findings,
)
from pr_reviewer.profiles import ReviewProfile, RiskCategory
from pr_reviewer.static_checks import dotted_name, iter_sql_interpolations, names_in

logger = logging.getLogger(__name__)

ANTHROPIC_DEFAULT_MODEL = "claude-opus-5-5"
OPENAI_DEFAULT_MODEL = "gpt-4.1"

ACTOR_PARAMS = {"user", "actor", "staff", "current_user", "requester", "principal", "operator", "staff_user"}
AUTH_CALL_RE = re.compile(
    r"(?i)^(require|check|ensure|assert|verify|has|can|enforce)_?(role|roles|permission|permissions|perm|perms|access|admin|scope)"
    r"|^authori[sz]e|^permission_required$|^roles_required$|^login_required$"
)
SQL_MUTATION_RE = re.compile(r"(?i)\b(delete\s+from|update|insert\s+into)\s+([\w.\"`]+)")
NONEABLE_CALLS = {"fetchone", "first", "one_or_none", "get", "find", "match", "search", "fullmatch", "scalar"}
NON_DICT_RECEIVERS = {"requests", "httpx", "session", "client", "http", "api"}
VALIDATOR_NAMES = {"int", "float", "isinstance", "fromisoformat", "strptime", "UUID", "Decimal", "fullmatch",
                   "match", "date", "datetime", "bool"}
NON_INPUT_PARAMS = {"self", "cls", "conn", "connection", "cursor", "cur", "db", "session", "engine"}


# --------------------------------------------------------------------------
# LLM schema
# --------------------------------------------------------------------------

class LLMFinding(BaseModel):
    path: str
    line: int
    side: Literal["RIGHT", "LEFT"] = "RIGHT"
    severity: Severity
    category: FindingCategory
    title: str
    explanation: str
    suggested_fix: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_snippet: str = ""
    risk_area: str | None = None
    label: str | None = Field(default=None, description="Free-form label, used for noise suppression (e.g. 'formatting')")
    confirms_static: bool = False


class LLMReview(BaseModel):
    findings: list[LLMFinding] = Field(default_factory=list)


LLMClient = Callable[[str, str], "str | dict | LLMReview"]


# --------------------------------------------------------------------------
# Offline semantic heuristics
# --------------------------------------------------------------------------

@dataclass
class _FuncUnit:
    path: str
    symbol: SymbolSpan
    node: ast.FunctionDef | ast.AsyncFunctionDef
    offset: int
    source_lines: list[str]

    def abs(self, node_or_line: ast.AST | int) -> int:
        line = node_or_line if isinstance(node_or_line, int) else node_or_line.lineno  # type: ignore[attr-defined]
        return line + self.offset

    def text(self, abs_line: int) -> str:
        idx = abs_line - self.symbol.start_line
        return self.source_lines[idx].strip() if 0 <= idx < len(self.source_lines) else ""


def _function_units(contexts: Iterable[HunkContext]) -> list[_FuncUnit]:
    units: dict[tuple[str, str], _FuncUnit] = {}
    for ctx in contexts:
        for sym in ctx.touched_symbols:
            key = (ctx.path, sym.qualname)
            if key in units or sym.kind == "class" or sym.qualname not in ctx.symbol_sources:
                continue
            src = ctx.symbol_sources[sym.qualname]
            try:
                tree = ast.parse(textwrap.dedent(src))
            except SyntaxError:
                continue
            fn = next((n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))), None)
            if fn is None:
                continue
            # dedented source starts at symbol.start_line -> AST line 1
            units[key] = _FuncUnit(ctx.path, sym, fn, sym.start_line - 1, src.splitlines())
    return list(units.values())


class _Heuristics:
    def __init__(self, profile: ReviewProfile, added: dict[str, set[int]]) -> None:
        self.profile = profile
        self.added = added
        self.enabled = profile.categories
        self.protected = {e.lower() for e in profile.protected_entities}
        self.out: list[Finding] = []

    def _changed(self, path: str, *candidates: int | None) -> int | None:
        for c in candidates:
            if c is not None and c in self.added.get(path, set()):
                return c
        return None

    def _severity(self, cat: RiskCategory) -> Severity:
        for a in self.profile.risk_areas:
            if a.category == cat:
                return a.severity.value  # type: ignore[return-value]
        return "medium"

    def emit(self, unit: _FuncUnit, line: int, cat: RiskCategory, detector: str, title: str, explanation: str,
             fix: str, confidence: float, severity: Severity | None = None,
             category: FindingCategory | None = None) -> None:
        if cat not in self.enabled:
            return
        self.out.append(Finding(
            finding_id=make_finding_id(detector, unit.path, line),
            path=unit.path, line=line, side="RIGHT",
            severity=severity or self._severity(cat),
            category=category or RISK_TO_FINDING_CATEGORY[cat.value],
            source="hybrid", title=title,
            explanation=f"In `{unit.symbol.qualname}`: {explanation}",
            suggested_fix=fix, confidence=confidence, evidence_snippet=unit.text(line),
            risk_area=cat.value, detector=detector,
        ))

    # -- R1: authorization around record mutations -------------------------
    def missing_auth(self, unit: _FuncUnit) -> None:
        fn = unit.node
        args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
        has_actor = any(a.arg in ACTOR_PARAMS or (a.annotation is not None and re.search(r"User|Staff", ast.unparse(a.annotation)))
                        for a in args)
        if not has_actor:
            return
        mutations: list[tuple[int, str]] = []
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args \
                    and node.func.attr in {"execute", "executemany", "executescript"}:
                arg = node.args[0]
                text = arg.value if isinstance(arg, ast.Constant) and isinstance(arg.value, str) else ast.unparse(arg)
                m = SQL_MUTATION_RE.search(text)
                if m:
                    table = m.group(2).strip('"`').lower()
                    if not self.protected or table in self.protected:
                        mutations.append((unit.abs(node), f"{m.group(1).upper().split()[0]} on {table}"))
        if not mutations:
            return
        mutations.sort()
        first_mut_line, first_mut = mutations[0]
        parents = {id(c): p for p in ast.walk(fn) for c in ast.iter_child_nodes(p)}
        auth_calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)
                      and AUTH_CALL_RE.search(dotted_name(n.func).split(".")[-1])]
        decorated = any(AUTH_CALL_RE.search(dotted_name(d).split(".")[-1]) for d in fn.decorator_list)
        sev: Severity = self._severity(RiskCategory.UNAUTHORIZED_RECORD_MUTATION)
        cat = RiskCategory.UNAUTHORIZED_RECORD_MUTATION
        if not auth_calls and not decorated:
            line = self._changed(unit.path, first_mut_line, *(l for l, _ in mutations), *sorted(self.added.get(unit.path, set()) & set(range(unit.symbol.start_line, unit.symbol.end_line + 1))))
            if line is None:
                return
            self.emit(unit, line, cat, "heuristic.missing_auth",
                      "Record mutation without role/permission check",
                      f"{first_mut} runs for any caller: the function takes a staff user but never calls a role "
                      "check (e.g. require_role) before changing a protected clinic record.",
                      "Call require_role(user, ...) with the allowed roles as the first statement, before any write.",
                      0.85, sev)
            return
        if decorated:
            return
        first_auth = min(auth_calls, key=lambda n: n.lineno)
        auth_line = unit.abs(first_auth)
        conditional: ast.If | ast.IfExp | None = None
        p = parents.get(id(first_auth))
        while p is not None and p is not fn:
            if isinstance(p, (ast.If, ast.IfExp)):
                conditional = p
                break
            p = parents.get(id(p))
        problems = []
        if auth_line > first_mut_line:
            problems.append(f"the role check runs only after {first_mut} has already been executed")
        if conditional is not None:
            problems.append(f"the role check is skipped unless `{ast.unparse(conditional.test)}` is true, so it can be bypassed")
        if not problems:
            return
        report_line = unit.abs(conditional) if conditional is not None else auth_line
        line = self._changed(unit.path, report_line, auth_line, first_mut_line)
        if line is None:
            return
        self.emit(unit, line, cat, "heuristic.auth_order",
                  "Permission check is late or conditional",
                  "; ".join(problems).capitalize() + ". Unauthorised staff can still change the record.",
                  "Make require_role(user, ...) unconditional and move it before the first database write.",
                  0.9, sev)

    # -- R2: off-by-one loop bounds -----------------------------------------
    def off_by_one(self, unit: _FuncUnit) -> None:
        for node in ast.walk(unit.node):
            if not (isinstance(node, ast.For) and isinstance(node.iter, ast.Call) and dotted_name(node.iter.func) == "range"
                    and isinstance(node.target, ast.Name) and node.iter.args):
                continue
            stop = node.iter.args[-1] if len(node.iter.args) <= 2 else node.iter.args[1]
            seq = _len_plus_one(stop)
            if seq is None:
                continue
            var = node.target.id
            indexes = any(isinstance(s, ast.Subscript) and ast.dump(s.value) == ast.dump(seq)
                          and isinstance(s.slice, ast.Name) and s.slice.id == var for s in ast.walk(node))
            if not indexes:
                continue
            line = self._changed(unit.path, unit.abs(node))
            if line is None:
                continue
            seq_txt = ast.unparse(seq)
            self.emit(unit, line, RiskCategory.OFF_BY_ONE_NONE_BUGS, "heuristic.off_by_one",
                      "Loop indexes one past the end",
                      f"`range(len({seq_txt}) + 1)` makes the last iteration read `{seq_txt}[len({seq_txt})]`, which "
                      "raises IndexError after earlier iterations have already applied their writes.",
                      f"Iterate directly (`for item in {seq_txt}:`) or use `range(len({seq_txt}))`.",
                      0.9, category="logic")

    # -- R3: None dereference ------------------------------------------------
    def none_deref(self, unit: _FuncUnit) -> None:
        fn = unit.node
        assigns: list[tuple[str, ast.AST, str]] = []
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                    and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute):
                call = node.value
                attr = call.func.attr
                if attr not in NONEABLE_CALLS:
                    continue
                if attr == "get" and (len(call.args) != 1 or call.keywords
                                      or dotted_name(call.func.value).split(".")[0].lower() in NON_DICT_RECEIVERS):
                    continue
                assigns.append((node.targets[0].id, node, attr))
        tests = _guard_tests(fn)
        for name, assign, attr in assigns:
            a_line = assign.lineno
            uses = sorted(
                (u for u in ast.walk(fn) if _derefs(u, name) and u.lineno >= a_line and u is not assign),
                key=lambda n: n.lineno,
            )
            for use in uses:
                guarded = any(a_line <= t.lineno <= use.lineno and name in names_in(t) for t in tests)
                if guarded:
                    break
                line = self._changed(unit.path, unit.abs(use), unit.abs(assign))
                if line is None:
                    break
                origin = f"{ast.unparse(assign.value)}"
                self.emit(unit, line, RiskCategory.OFF_BY_ONE_NONE_BUGS, "heuristic.none_deref",
                          f"Possible None dereference of `{name}`",
                          f"`{name}` comes from `{origin}`, which returns None when nothing matches, and is "
                          f"used as `{ast.unparse(use)}` without a None check (TypeError/AttributeError at runtime).",
                          f"Check `if {name} is None:` and raise a domain error (or supply a default) before using it.",
                          0.8)
                break
        for node in ast.walk(fn):  # direct chains: cur.fetchone()[0]
            if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Call) \
                    and isinstance(node.value.func, ast.Attribute) and node.value.func.attr in {"fetchone", "first"}:
                line = self._changed(unit.path, unit.abs(node))
                if line is not None:
                    self.emit(unit, line, RiskCategory.OFF_BY_ONE_NONE_BUGS, "heuristic.none_deref_chain",
                              "Indexing fetchone() result directly",
                              "fetchone() returns None when no row matches; indexing it directly raises TypeError.",
                              "Assign the row, check for None, then index.", 0.8)

    # -- R4: unvalidated parameters reaching SQL -----------------------------
    def unvalidated_sql_params(self, unit: _FuncUnit) -> None:
        fn = unit.node
        params = {a.arg for a in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]} - NON_INPUT_PARAMS - ACTOR_PARAMS
        reaching: set[str] = set()
        for hit in iter_sql_interpolations(fn):
            reaching |= hit.names & params
        if not reaching:
            return
        validated: set[str] = set()
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                fname = dotted_name(node.func).split(".")[-1]
                if fname in VALIDATOR_NAMES or fname.startswith(("parse_", "validate", "_validate", "clean_")):
                    validated |= set().union(set(), *(names_in(a) for a in node.args))
            elif isinstance(node, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops):
                validated |= names_in(node.left)
        missing = sorted(reaching - validated)
        if not missing:
            return
        line = self._changed(unit.path, unit.symbol.def_line)
        if line is None:
            return
        self.emit(unit, line, RiskCategory.SQL_INJECTION_INPUT_VALIDATION, "heuristic.unvalidated_sql_params",
                  "Request parameters reach SQL without validation",
                  f"parameter(s) {', '.join(f'`{m}`' for m in missing)} flow into a SQL query with no type, format "
                  "or allow-list check, so malformed or hostile values reach the database layer.",
                  "Validate at the boundary: parse dates with date.fromisoformat, cast IDs with int() and check > 0, "
                  "and allow-list enum-like values (status) before querying.",
                  0.7, severity="high")

    def run(self, units: list[_FuncUnit]) -> list[Finding]:
        for u in units:
            self.missing_auth(u)
            self.off_by_one(u)
            self.none_deref(u)
            self.unvalidated_sql_params(u)
        return self.out


def _len_plus_one(stop: ast.AST) -> ast.AST | None:
    if isinstance(stop, ast.BinOp) and isinstance(stop.op, ast.Add):
        for a, b in ((stop.left, stop.right), (stop.right, stop.left)):
            if isinstance(a, ast.Call) and dotted_name(a.func) == "len" and a.args \
                    and isinstance(b, ast.Constant) and b.value == 1:
                return a.args[0]
    return None


def _derefs(node: ast.AST, name: str) -> bool:
    def is_name(n: ast.AST) -> bool:
        return isinstance(n, ast.Name) and n.id == name
    if isinstance(node, (ast.Subscript, ast.Attribute)) and is_name(node.value):
        return True
    if isinstance(node, ast.BinOp) and (is_name(node.left) or is_name(node.right)) \
            and not isinstance(node.op, ast.Mod):
        return True
    if isinstance(node, ast.Assign) and is_name(node.value) and isinstance(node.targets[0], ast.Tuple):
        return True
    return False


def _guard_tests(fn: ast.AST) -> list[ast.AST]:
    tests: list[ast.AST] = []
    for n in ast.walk(fn):
        if isinstance(n, (ast.If, ast.IfExp, ast.While)):
            tests.append(n.test)
        elif isinstance(n, ast.Assert):
            tests.append(n.test)
        elif isinstance(n, ast.BoolOp):
            tests.extend(n.values[:-1])
        elif isinstance(n, ast.comprehension):
            tests.extend(n.ifs)
    return tests


# --------------------------------------------------------------------------
# Enrichment of static findings
# --------------------------------------------------------------------------

def _enrich_static(static: list[Finding], units: list[_FuncUnit], profile: ReviewProfile) -> list[Finding]:
    protected = {e.lower() for e in profile.protected_entities}
    out = []
    for f in static:
        unit = next((u for u in units if u.path == f.path and u.symbol.contains(f.line)), None)
        if unit is None:
            out.append(f)
            continue
        extra = f" (in `{unit.symbol.qualname}`)"
        update: dict[str, Any] = {"explanation": f.explanation + extra}
        if f.risk_area == RiskCategory.SILENT_EXCEPTION_SWALLOWING.value:
            tables = sorted({m.group(2).strip('"`').lower() for line in unit.source_lines
                             for m in SQL_MUTATION_RE.finditer(line)} & protected)
            if tables:
                update["explanation"] = (f.explanation + extra + f" Writes to protected table(s) {', '.join(tables)} "
                                         "happen inside this try block, so a mid-loop failure leaves them partially "
                                         "updated with no rollback or alert.")
                update["source"] = "hybrid"
                update["confidence"] = max(f.confidence, 0.95)
        out.append(f.model_copy(update=update))
    return out


# --------------------------------------------------------------------------
# LLM providers
# --------------------------------------------------------------------------

SYSTEM_PROMPT = """You are a senior security and data-integrity reviewer for {display_name}.
Domain: {domain}. Out of scope (never comment on): {out_of_scope}.
Protected records: {protected}.

Focus areas, in priority order:
{focus}

Do NOT report: {noise}.

Rules:
- Only report real defects introduced by this PR, on lines marked with '>' (added lines, side RIGHT).
- Prefer logic/authorization/None/off-by-one problems the static findings below did not cover.
- If you agree with a static finding, you may return it with confirms_static=true and a richer explanation; do not restate it otherwise.
- Use exact new-file line numbers shown in the listing. Be precise; low-confidence guesses should get confidence < 0.6.
- category must be one of security, bug, logic, reliability. risk_area should be one of: {risk_ids}.
Return JSON: {{"findings": [{{"path","line","side","severity","category","title","explanation","suggested_fix","confidence","evidence_snippet","risk_area","label","confirms_static"}}]}}."""


def build_prompts(contexts: list[HunkContext], profile: ReviewProfile, static_findings: list[Finding]) -> tuple[str, str]:
    system = SYSTEM_PROMPT.format(
        display_name=profile.display_name, domain=profile.domain_name,
        out_of_scope="; ".join(profile.out_of_scope) or "none",
        protected=", ".join(profile.protected_entities) or "all records",
        focus="\n".join(f"- [{a.severity.value}] {a.title}: {a.description}" for a in profile.risk_areas),
        noise="; ".join(r.description for r in profile.noise_suppression) or "nothing",
        risk_ids=", ".join(c.value for c in profile.categories),
    )
    parts = ["## Static findings already reported", json.dumps(
        [{"path": f.path, "line": f.line, "title": f.title, "risk_area": f.risk_area} for f in static_findings], indent=1)]
    seen: set[tuple[str, str]] = set()
    for ctx in contexts:
        parts.append(f"\n## Hunk {ctx.path} {ctx.hunk_header}\n```\n{ctx.render()}\n```")
        added = {ln.number for ln in ctx.surrounding if ln.changed}
        for sym in ctx.touched_symbols:
            if (ctx.path, sym.qualname) in seen or sym.qualname not in ctx.symbol_sources:
                continue
            seen.add((ctx.path, sym.qualname))
            body = ctx.symbol_sources[sym.qualname].splitlines()
            listing = "\n".join(f"{'>' if (sym.start_line + i) in added else ' '} {sym.start_line + i:>5} | {t}"
                                for i, t in enumerate(body))
            parts.append(f"\n### Full source of `{sym.qualname}` ({ctx.path})\n```\n{listing}\n```")
    return system, "\n".join(parts)


def _select_provider() -> str | None:
    forced = os.environ.get("DENTICARE_LLM_PROVIDER", "").lower().strip()
    order = [forced] if forced in {"anthropic", "openai"} else ["anthropic", "openai"]
    for prov in order:
        if prov == "anthropic" and os.environ.get("ANTHROPIC_API_KEY"):
            try:
                import anthropic  # noqa: F401
                return "anthropic"
            except ImportError:
                logger.info("ANTHROPIC_API_KEY set but `anthropic` SDK not installed")
        if prov == "openai" and os.environ.get("OPENAI_API_KEY"):
            try:
                import openai  # noqa: F401
                return "openai"
            except ImportError:
                logger.info("OPENAI_API_KEY set but `openai` SDK not installed")
    return None


def _call_anthropic(system: str, user: str) -> LLMReview:
    import anthropic

    client = anthropic.Anthropic()
    resp = client.messages.parse(
        model=os.environ.get("DENTICARE_ANTHROPIC_MODEL", ANTHROPIC_DEFAULT_MODEL),
        max_tokens=16000,
        output_config={"effort": "high"},
        system=system,
        messages=[{"role": "user", "content": user}],
        output_format=LLMReview,
    )
    if getattr(resp, "stop_reason", None) == "refusal":
        raise RuntimeError("model declined the review request")
    return resp.parsed_output


def _call_openai(system: str, user: str) -> LLMReview:
    import openai

    client = openai.OpenAI()
    resp = client.chat.completions.create(
        model=os.environ.get("DENTICARE_OPENAI_MODEL", OPENAI_DEFAULT_MODEL),
        response_format={"type": "json_object"},
        messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
    )
    return LLMReview.model_validate_json(resp.choices[0].message.content or "{}")


def _coerce_review(raw: Any) -> LLMReview:
    if isinstance(raw, LLMReview):
        return raw
    if isinstance(raw, str):
        raw = json.loads(raw)
    if isinstance(raw, list):
        raw = {"findings": raw}
    return LLMReview.model_validate(raw)


def run_llm_review(contexts: list[HunkContext], profile: ReviewProfile, static_findings: list[Finding],
                   llm_client: LLMClient | None = None) -> tuple[list[LLMFinding], str | None]:
    """Returns (findings, engine_name). Never raises; returns ([], None) on any failure."""
    engine: str | None = "custom" if llm_client else _select_provider()
    if engine is None:
        return [], None
    system, user = build_prompts(contexts, profile, static_findings)
    try:
        if llm_client is not None:
            review = _coerce_review(llm_client(system, user))
        elif engine == "anthropic":
            review = _call_anthropic(system, user)
        else:
            review = _call_openai(system, user)
    except (ValidationError, json.JSONDecodeError) as exc:
        logger.warning("LLM returned unusable output (%s); using offline result", exc)
        return [], None
    except Exception as exc:  # network, auth, SDK version drift... never crash the review
        logger.warning("LLM review failed (%s: %s); using offline result", type(exc).__name__, exc)
        return [], None
    return review.findings, engine


# --------------------------------------------------------------------------
# Merge + filter
# --------------------------------------------------------------------------

def _same_issue(a: Finding, path: str, line: int, risk: str | None, category: str, tol: int = 2) -> bool:
    if a.path != path or abs(a.line - line) > tol:
        return False
    if risk and a.risk_area:
        return a.risk_area == risk
    return a.category == category


def _merge(base: list[Finding], new: Finding) -> list[Finding]:
    for i, f in enumerate(base):
        if _same_issue(f, new.path, new.line, new.risk_area, new.category, tol=0 if new.source == "hybrid" else 2):
            merged = f.model_copy(update={
                "source": "hybrid" if f.source != new.source else f.source,
                "confidence": max(f.confidence, new.confidence),
                "explanation": f.explanation if new.explanation in f.explanation else f"{f.explanation} {new.explanation}",
            })
            base[i] = merged
            return base
    base.append(new)
    return base


def _added_lines(diff: ParsedDiff) -> dict[str, set[int]]:
    return {f.path: {ln.new_line for ln in f.lines if ln.kind == "added" and ln.new_line} for f in diff.files}


def audit_pr(
    file_diffs: ParsedDiff | Iterable[FileDiff],
    context_snippets: list[HunkContext],
    profile: ReviewProfile,
    static_findings: list[Finding],
    use_llm: bool = True,
    offline: bool = False,
    *,
    llm_client: LLMClient | None = None,
    apply_thresholds: bool = True,
) -> list[Finding]:
    """Run the semantic stage and return the final review findings.

    ``llm_client`` is an optional ``(system_prompt, user_prompt) -> JSON``
    callable, used instead of a real provider (tests, custom gateways).
    """
    diff = file_diffs if isinstance(file_diffs, ParsedDiff) else ParsedDiff(files=list(file_diffs))
    added = _added_lines(diff)
    units = _function_units(context_snippets)

    findings = _enrich_static(list(static_findings), units, profile)
    for f in _Heuristics(profile, added).run(units):
        findings = _merge(findings, f)

    if use_llm and not offline:
        llm_findings, engine = run_llm_review(context_snippets, profile, findings, llm_client)
        for lf in llm_findings:
            if lf.label and profile.is_suppressed(lf.label):
                continue
            risk = lf.risk_area if lf.risk_area in {c.value for c in RiskCategory} else None
            if lf.label and lf.label not in {c.value for c in RiskCategory} and risk is None \
                    and profile.is_suppressed(lf.label):
                continue
            try:
                cand = Finding(
                    finding_id=make_finding_id(f"llm.{engine}", lf.path, lf.line, lf.side),
                    path=lf.path, line=lf.line, side=lf.side, severity=lf.severity, category=lf.category,
                    source="llm", title=lf.title[:160], explanation=lf.explanation, suggested_fix=lf.suggested_fix,
                    confidence=lf.confidence, evidence_snippet=lf.evidence_snippet, risk_area=risk,
                    detector=f"llm.{engine}",
                )
            except ValidationError as exc:
                logger.info("dropping malformed LLM finding: %s", exc)
                continue
            findings = _merge(findings, cand)
        if engine:
            logger.info("semantic stage used LLM engine %s", engine)
    else:
        logger.info("semantic stage ran offline heuristics only")

    # Inline comments must land on real diff lines.
    findings = [f for f in findings if is_valid_inline_target(diff, f.path, f.line, f.side)]
    if apply_thresholds:
        t = profile.thresholds
        findings = [f for f in findings if f.confidence >= t.min_confidence_to_comment]
        findings = sort_findings(findings)[: t.max_comments_per_pr]
    return sort_findings(findings)
