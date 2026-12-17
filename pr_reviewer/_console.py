"""Console helpers."""

from __future__ import annotations

import sys


def ensure_utf8_stdio() -> None:
    """Switch stdout/stderr to UTF-8 where the stream supports it.

    Windows consoles (PowerShell, cmd) default to a legacy code page such as
    cp1252, which cannot encode symbols the reports use (for example → or 🔴).
    Streams that cannot be reconfigured (pipes replaced by test harnesses, etc.)
    are left alone.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        encoding = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if reconfigure is None or encoding == "utf8":
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError, TypeError):
            pass
