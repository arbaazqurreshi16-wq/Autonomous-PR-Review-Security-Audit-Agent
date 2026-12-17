"""Unified Git diff parser.

Turns ``git diff`` / GitHub ``.diff`` output into Pydantic models so the
reviewer can reason about exactly which lines changed and, crucially, so that
inline review comments only ever land on lines that actually appear in the
diff (GitHub rejects comments on lines outside a hunk).

Line conventions (matching the GitHub review-comments API):

* ``side="RIGHT"``: the line exists in the new file (added ``+`` or context).
  Addressed by ``new_line``.
* ``side="LEFT"``: the line exists only in the old file (removed ``-``).
  Addressed by ``old_line``.
* Context lines are reported with ``side="RIGHT"`` but are valid targets on
  both sides (via their ``old_line`` on LEFT).
* ``diff_position``: 1-based offset within the file's diff, counted from the
  line after the first ``@@`` header; later ``@@`` headers occupy a position.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable, Literal

from pydantic import BaseModel, ConfigDict, Field

Side = Literal["RIGHT", "LEFT"]
LineKind = Literal["added", "removed", "context"]
FileStatus = Literal["added", "deleted", "modified", "renamed"]

_HUNK_RE = re.compile(
    r"^@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))? "
    r"\+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@ ?(?P<section>.*)$"
)
_DIFF_GIT_RE = re.compile(r"^diff --git a/(?P<a>.+?) b/(?P<b>.+)$")


class DiffParseError(ValueError):
    """Raised when the diff text is structurally malformed."""


class ChangedLine(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str
    kind: LineKind
    old_line: int | None = Field(description="Line number in the old file; None for added lines")
    new_line: int | None = Field(description="Line number in the new file; None for removed lines")
    side: Side
    diff_position: int = Field(ge=1)
    content: str = Field(description="Line text without the leading +/-/space marker")
    no_newline_at_eof: bool = False

    @property
    def line(self) -> int:
        """The line number addressed by ``side``."""
        value = self.new_line if self.side == "RIGHT" else self.old_line
        assert value is not None
        return value


class DiffHunk(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    section_header: str = ""
    header_position: int = Field(ge=0, description="diff_position of the @@ line (0 for the first hunk)")
    lines: list[ChangedLine]

    @property
    def new_end(self) -> int:
        """Last new-file line covered by this hunk (inclusive)."""
        return self.new_start + max(self.new_count, 1) - 1

    @property
    def old_end(self) -> int:
        return self.old_start + max(self.old_count, 1) - 1

    @property
    def added(self) -> list[ChangedLine]:
        return [ln for ln in self.lines if ln.kind == "added"]

    @property
    def removed(self) -> list[ChangedLine]:
        return [ln for ln in self.lines if ln.kind == "removed"]

    @property
    def changed_new_lines(self) -> list[int]:
        return [ln.new_line for ln in self.added if ln.new_line is not None]


class FileDiff(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str = Field(description="Path in the new tree (old path for deleted files)")
    old_path: str | None
    new_path: str | None
    status: FileStatus
    is_binary: bool = False
    hunks: list[DiffHunk] = Field(default_factory=list)

    @property
    def lines(self) -> list[ChangedLine]:
        return [ln for h in self.hunks for ln in h.lines]

    @property
    def additions(self) -> int:
        return sum(len(h.added) for h in self.hunks)

    @property
    def deletions(self) -> int:
        return sum(len(h.removed) for h in self.hunks)

    def find_line(self, line: int, side: Side = "RIGHT") -> ChangedLine | None:
        for ln in self.lines:
            if side == "RIGHT" and ln.new_line == line and ln.kind != "removed":
                return ln
            if side == "LEFT" and ln.old_line == line and ln.kind != "added":
                return ln
        return None

    def is_valid_inline_target(self, line: int, side: Side = "RIGHT") -> bool:
        return self.find_line(line, side) is not None


class ParsedDiff(BaseModel):
    model_config = ConfigDict(frozen=True)

    files: list[FileDiff]

    @property
    def paths(self) -> list[str]:
        return [f.path for f in self.files]

    def file(self, path: str) -> FileDiff | None:
        for f in self.files:
            if path in (f.path, f.new_path, f.old_path):
                return f
        return None

    def is_valid_inline_target(self, path: str, line: int, side: Side = "RIGHT") -> bool:
        return is_valid_inline_target(self, path, line, side)


def is_valid_inline_target(diff: ParsedDiff | FileDiff, path: str, line: int, side: Side = "RIGHT") -> bool:
    """Return True only if ``(path, line, side)`` is a line present in the diff.

    RIGHT targets must be added or context lines (by new-file number); LEFT
    targets must be removed or context lines (by old-file number). Anything
    outside a hunk, on an unknown file, or with a bad side is rejected.
    """
    if side not in ("RIGHT", "LEFT") or not isinstance(line, int) or line < 1:
        return False
    if isinstance(diff, FileDiff):
        if path not in (diff.path, diff.new_path, diff.old_path):
            return False
        file_diff: FileDiff | None = diff
    else:
        file_diff = diff.file(path)
    if file_diff is None:
        return False
    return file_diff.is_valid_inline_target(line, side)


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

def _strip_prefix(raw: str) -> str | None:
    raw = raw.split("\t", 1)[0].strip()
    if raw == "/dev/null":
        return None
    if raw.startswith(("a/", "b/")):
        return raw[2:]
    return raw


class _FileBuilder:
    def __init__(self) -> None:
        self.old_path: str | None = None
        self.new_path: str | None = None
        self.git_a: str | None = None
        self.git_b: str | None = None
        self.is_new = False
        self.is_deleted = False
        self.is_rename = False
        self.is_binary = False
        self.saw_minus = False
        self.saw_plus = False
        self.hunks: list[DiffHunk] = []

    @property
    def path(self) -> str:
        if self.saw_plus or self.saw_minus:
            p = self.new_path or self.old_path
        else:
            p = self.git_b or self.git_a
        if p is None:
            raise DiffParseError("could not determine file path")
        return p

    def build(self) -> FileDiff:
        old = self.old_path if (self.saw_minus or self.saw_plus) else self.git_a
        new = self.new_path if (self.saw_minus or self.saw_plus) else self.git_b
        if self.is_new:
            old = None
        if self.is_deleted:
            new = None
        if old is None and new is not None:
            status: FileStatus = "added"
        elif new is None and old is not None:
            status = "deleted"
        elif self.is_rename or (old and new and old != new):
            status = "renamed"
        else:
            status = "modified"
        return FileDiff(
            path=self.path,
            old_path=old,
            new_path=new,
            status=status,
            is_binary=self.is_binary,
            hunks=self.hunks,
        )


def parse_unified_diff(text: str) -> ParsedDiff:
    """Parse unified diff text (single or multi-file) into a :class:`ParsedDiff`."""
    lines = text.splitlines()
    files: list[FileDiff] = []
    cur: _FileBuilder | None = None
    position = 0  # per-file diff position counter
    i = 0

    def flush() -> None:
        nonlocal cur
        if cur is not None:
            files.append(cur.build())
        cur = None

    while i < len(lines):
        line = lines[i]

        m = _DIFF_GIT_RE.match(line)
        if m:
            flush()
            cur = _FileBuilder()
            cur.git_a, cur.git_b = m.group("a"), m.group("b")
            position = 0
            i += 1
            continue

        if line.startswith("--- ") and (i + 1 < len(lines) and lines[i + 1].startswith("+++ ")):
            if cur is None or cur.hunks:
                # Plain (non-git) diff: a new file section starts here.
                flush()
                cur = _FileBuilder()
                position = 0
            cur.old_path = _strip_prefix(line[4:])
            cur.new_path = _strip_prefix(lines[i + 1][4:])
            cur.saw_minus = cur.saw_plus = True
            if cur.old_path is None:
                cur.is_new = True
            if cur.new_path is None:
                cur.is_deleted = True
            i += 2
            continue

        if cur is not None and not cur.hunks:
            if line.startswith("new file mode"):
                cur.is_new = True
            elif line.startswith("deleted file mode"):
                cur.is_deleted = True
            elif line.startswith(("rename from ", "rename to ", "similarity index")):
                cur.is_rename = True
            elif line.startswith("Binary files ") or line == "GIT binary patch":
                cur.is_binary = True

        hm = _HUNK_RE.match(line)
        if hm:
            if cur is None:
                raise DiffParseError(f"hunk header without file header at line {i + 1}")
            path = cur.path
            old_start = int(hm.group("old_start"))
            new_start = int(hm.group("new_start"))
            old_count = int(hm.group("old_count")) if hm.group("old_count") is not None else 1
            new_count = int(hm.group("new_count")) if hm.group("new_count") is not None else 1
            header_position = position
            if cur.hunks:
                position += 1  # subsequent @@ lines occupy a position
                header_position = position
            old_no, new_no = old_start, new_start
            old_left, new_left = old_count, new_count
            body: list[ChangedLine] = []
            i += 1
            # Consume exactly the number of lines announced by the header so
            # that removed lines beginning with "--" are never misread.
            while i < len(lines) and (old_left > 0 or new_left > 0):
                raw = lines[i]
                if raw.startswith("\\"):
                    if body:
                        body[-1] = body[-1].model_copy(update={"no_newline_at_eof": True})
                    i += 1
                    continue
                marker, content = (raw[:1], raw[1:]) if raw else (" ", "")
                position += 1
                if marker == "+":
                    body.append(ChangedLine(path=path, kind="added", old_line=None, new_line=new_no,
                                            side="RIGHT", diff_position=position, content=content))
                    new_no += 1
                    new_left -= 1
                elif marker == "-":
                    body.append(ChangedLine(path=path, kind="removed", old_line=old_no, new_line=None,
                                            side="LEFT", diff_position=position, content=content))
                    old_no += 1
                    old_left -= 1
                elif marker == " ":
                    body.append(ChangedLine(path=path, kind="context", old_line=old_no, new_line=new_no,
                                            side="RIGHT", diff_position=position, content=content))
                    old_no += 1
                    new_no += 1
                    old_left -= 1
                    new_left -= 1
                else:
                    raise DiffParseError(f"unexpected line in hunk at line {i + 1}: {raw!r}")
                i += 1
            if old_left < 0 or new_left < 0 or old_left > 0 or new_left > 0:
                raise DiffParseError(
                    f"hunk line counts do not match header for {path} @@ -{old_start},{old_count} +{new_start},{new_count}"
                )
            # Trailing "\ No newline" marker after the last counted line.
            while i < len(lines) and lines[i].startswith("\\"):
                if body:
                    body[-1] = body[-1].model_copy(update={"no_newline_at_eof": True})
                i += 1
            cur.hunks.append(DiffHunk(path=path, old_start=old_start, old_count=old_count,
                                      new_start=new_start, new_count=new_count,
                                      section_header=hm.group("section").strip(),
                                      header_position=header_position, lines=body))
            continue

        i += 1

    flush()
    return ParsedDiff(files=files)


def parse_diff_file(path: str | Path) -> ParsedDiff:
    return parse_unified_diff(Path(path).read_text(encoding="utf-8"))


def iter_added_lines(diff: ParsedDiff) -> Iterable[ChangedLine]:
    for f in diff.files:
        for ln in f.lines:
            if ln.kind == "added":
                yield ln
