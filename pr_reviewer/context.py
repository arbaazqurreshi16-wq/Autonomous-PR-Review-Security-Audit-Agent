"""Context extraction for changed hunks.

For every hunk in a :class:`~pr_reviewer.diff_parser.FileDiff`, read the
post-change source file from the fixture/checkout repository and collect:

* a window of surrounding lines (``window`` lines before and after the hunk),
* the chain of enclosing class/function definitions around the change
  (outermost -> innermost), and
* every symbol whose body was touched by an added line.

Python files are analysed with :mod:`ast` for exact spans (decorators
included). Other files, or Python that fails to parse, fall back to an
indentation-based scan for ``def``/``class``/``function`` headers.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from pr_reviewer.diff_parser import DiffHunk, FileDiff, ParsedDiff

SymbolKind = Literal["class", "function", "async_function"]

_FALLBACK_DEF_RE = re.compile(
    r"^(?P<indent>\s*)(?:async\s+def|def|class|function|func|fn)\s+(?P<name>[A-Za-z_][\w]*)"
)


class SymbolSpan(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    qualname: str
    kind: SymbolKind
    start_line: int = Field(description="First line incl. decorators")
    def_line: int = Field(description="Line of the def/class keyword")
    end_line: int
    signature: str
    depth: int = 0

    def contains(self, line: int) -> bool:
        return self.start_line <= line <= self.end_line

    def contains_range(self, start: int, end: int) -> bool:
        return self.start_line <= start and end <= self.end_line


class SourceLine(BaseModel):
    model_config = ConfigDict(frozen=True)

    number: int
    text: str
    changed: bool = False


class HunkContext(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str
    hunk_index: int
    hunk_header: str
    start_line: int = Field(description="First new-file line of the hunk")
    end_line: int = Field(description="Last new-file line of the hunk")
    window_start: int
    window_end: int
    surrounding: list[SourceLine]
    enclosing: list[SymbolSpan] = Field(description="Symbols containing the whole changed range, outer -> inner")
    touched_symbols: list[SymbolSpan] = Field(description="Innermost symbols containing each added line")
    source_available: bool = True
    symbol_sources: dict[str, str] = Field(
        default_factory=dict,
        description="Full source text of each touched symbol, keyed by qualname (lines start_line..end_line)",
    )

    @property
    def innermost(self) -> SymbolSpan | None:
        return self.enclosing[-1] if self.enclosing else None

    @property
    def enclosing_qualnames(self) -> list[str]:
        return [s.qualname for s in self.enclosing]

    @property
    def touched_qualnames(self) -> list[str]:
        return [s.qualname for s in self.touched_symbols]

    def render(self) -> str:
        """Prompt-ready text block, changed lines marked with '>'."""
        scope = " > ".join(self.enclosing_qualnames) or "<module>"
        out = [f"# {self.path}  [{self.hunk_header}]  scope: {scope}"]
        for ln in self.surrounding:
            out.append(f"{'>' if ln.changed else ' '} {ln.number:>5} | {ln.text}")
        return "\n".join(out)


# --------------------------------------------------------------------------
# Symbol discovery
# --------------------------------------------------------------------------

def _python_symbols(source: str) -> list[SymbolSpan]:
    tree = ast.parse(source)
    lines = source.splitlines()
    spans: list[SymbolSpan] = []

    def visit(node: ast.AST, prefix: str, depth: int) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                kind: SymbolKind = (
                    "class" if isinstance(child, ast.ClassDef)
                    else "async_function" if isinstance(child, ast.AsyncFunctionDef)
                    else "function"
                )
                start = min([child.lineno, *(d.lineno for d in child.decorator_list)])
                qual = f"{prefix}.{child.name}" if prefix else child.name
                spans.append(SymbolSpan(
                    name=child.name, qualname=qual, kind=kind, start_line=start,
                    def_line=child.lineno, end_line=child.end_lineno or child.lineno,
                    signature=lines[child.lineno - 1].strip(), depth=depth,
                ))
                visit(child, qual, depth + 1)
            else:
                visit(child, prefix, depth)

    visit(tree, "", 0)
    return spans


def _fallback_symbols(source: str) -> list[SymbolSpan]:
    """Indentation heuristic for non-Python or unparsable files."""
    lines = source.splitlines()
    spans: list[SymbolSpan] = []
    stack: list[tuple[int, str, int, str, str]] = []  # (indent, qualname, def_line, name, kind)

    def close(until_indent: int, end_line: int) -> None:
        while stack and stack[-1][0] >= until_indent:
            indent, qual, def_line, name, kind = stack.pop()
            spans.append(SymbolSpan(name=name, qualname=qual, kind=kind, start_line=def_line,  # type: ignore[arg-type]
                                    def_line=def_line, end_line=max(def_line, end_line),
                                    signature=lines[def_line - 1].strip(), depth=len(stack)))

    last_code = 0
    for no, text in enumerate(lines, start=1):
        if not text.strip():
            continue
        indent = len(text) - len(text.lstrip())
        if stack and indent <= stack[-1][0]:
            close(indent, last_code)
        m = _FALLBACK_DEF_RE.match(text)
        if m:
            name = m.group("name")
            kind = "class" if text.lstrip().startswith("class") else (
                "async_function" if text.lstrip().startswith("async") else "function")
            qual = f"{stack[-1][1]}.{name}" if stack else name
            stack.append((indent, qual, no, name, kind))
        last_code = no
    close(-1, last_code)
    spans.sort(key=lambda s: (s.start_line, s.depth))
    return spans


def find_symbols(source: str, path: str = "") -> list[SymbolSpan]:
    if path.endswith(".py") or not path:
        try:
            return _python_symbols(source)
        except SyntaxError:
            pass
    return _fallback_symbols(source)


def enclosing_symbols(symbols: list[SymbolSpan], start: int, end: int | None = None) -> list[SymbolSpan]:
    """Symbols that contain the whole ``[start, end]`` range, outermost first."""
    end = start if end is None else end
    hits = [s for s in symbols if s.contains_range(start, end)]
    return sorted(hits, key=lambda s: (s.depth, s.start_line))


def innermost_symbol(symbols: list[SymbolSpan], line: int) -> SymbolSpan | None:
    chain = enclosing_symbols(symbols, line)
    return chain[-1] if chain else None


# --------------------------------------------------------------------------
# Extractor
# --------------------------------------------------------------------------

class ContextExtractor:
    """Builds :class:`HunkContext` objects from a repo checkout (post-change tree)."""

    def __init__(self, repo_root: str | Path, window: int = 5) -> None:
        self.repo_root = Path(repo_root)
        if window < 0:
            raise ValueError("window must be >= 0")
        self.window = window
        self._cache: dict[str, tuple[list[str], list[SymbolSpan]] | None] = {}

    def _load(self, path: str) -> tuple[list[str], list[SymbolSpan]] | None:
        if path not in self._cache:
            full = (self.repo_root / path).resolve()
            # Never read outside the repo root (paths come from untrusted diffs).
            if not full.is_relative_to(self.repo_root.resolve()) or not full.is_file():
                self._cache[path] = None
            else:
                src = full.read_text(encoding="utf-8", errors="replace")
                self._cache[path] = (src.splitlines(), find_symbols(src, path))
        return self._cache[path]

    def symbols_for(self, path: str) -> list[SymbolSpan]:
        loaded = self._load(path)
        return loaded[1] if loaded else []

    def for_hunk(self, file_diff: FileDiff, hunk_index: int) -> HunkContext:
        hunk: DiffHunk = file_diff.hunks[hunk_index]
        header = f"@@ -{hunk.old_start},{hunk.old_count} +{hunk.new_start},{hunk.new_count} @@"
        start, end = hunk.new_start, hunk.new_end
        changed = set(hunk.changed_new_lines)
        loaded = None if file_diff.status == "deleted" else self._load(file_diff.path)
        if loaded is None:
            return HunkContext(path=file_diff.path, hunk_index=hunk_index, hunk_header=header,
                               start_line=start, end_line=end, window_start=start, window_end=end,
                               surrounding=[], enclosing=[], touched_symbols=[], source_available=False)
        lines, symbols = loaded
        w_start = max(1, start - self.window)
        w_end = min(len(lines), end + self.window)
        surrounding = [SourceLine(number=n, text=lines[n - 1], changed=n in changed)
                       for n in range(w_start, w_end + 1)]

        # Scope = symbols containing every added line (or the hunk span if pure deletion).
        if changed:
            c_start, c_end = min(changed), max(changed)
        else:
            c_start, c_end = start, end
        enclosing = enclosing_symbols(symbols, c_start, c_end)

        touched: list[SymbolSpan] = []
        for n in sorted(changed):
            if not lines[n - 1].strip():
                continue  # blank added lines carry no scope signal
            sym = innermost_symbol(symbols, n)
            if sym is not None and sym not in touched:
                touched.append(sym)

        return HunkContext(path=file_diff.path, hunk_index=hunk_index, hunk_header=header,
                           start_line=start, end_line=end, window_start=w_start, window_end=w_end,
                           surrounding=surrounding, enclosing=enclosing, touched_symbols=touched,
                           symbol_sources={s.qualname: "\n".join(lines[s.start_line - 1:s.end_line])
                                           for s in touched})

    def for_file(self, file_diff: FileDiff) -> list[HunkContext]:
        return [self.for_hunk(file_diff, i) for i in range(len(file_diff.hunks))]

    def for_diff(self, diff: ParsedDiff) -> list[HunkContext]:
        return [ctx for f in diff.files for ctx in self.for_file(f)]
