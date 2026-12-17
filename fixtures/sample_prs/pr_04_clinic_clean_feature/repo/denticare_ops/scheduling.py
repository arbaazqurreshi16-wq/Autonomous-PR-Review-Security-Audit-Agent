"""Chair and dentist scheduling helpers."""

from __future__ import annotations

import logging
import sqlite3
from datetime import date, datetime, time, timedelta

logger = logging.getLogger(__name__)

CLINIC_OPEN = time(8, 0)
CLINIC_CLOSE = time(18, 0)
ALLOWED_SLOT_MINUTES = frozenset({15, 30, 45, 60})


class SchedulingError(Exception):
    """Base error for scheduling failures surfaced to the front desk."""


def parse_day(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise SchedulingError(f"invalid date {value!r}, expected YYYY-MM-DD") from exc


def find_open_slots(
    conn: sqlite3.Connection, dentist_id: int, day: str, slot_minutes: int = 30
) -> list[datetime]:
    """Return start times of free slots for a dentist on ``day``.

    A slot is free when it does not overlap any booked appointment. Slots
    never extend past closing time.
    """
    if not isinstance(dentist_id, int) or dentist_id < 1:
        raise SchedulingError("dentist_id must be a positive integer")
    if slot_minutes not in ALLOWED_SLOT_MINUTES:
        raise SchedulingError(f"slot_minutes must be one of {sorted(ALLOWED_SLOT_MINUTES)}")
    target = parse_day(day)

    try:
        rows = conn.execute(
            "SELECT starts_at, ends_at FROM appointments "
            "WHERE dentist_id = ? AND date(starts_at) = ? AND status = 'booked' "
            "ORDER BY starts_at",
            (dentist_id, target.isoformat()),
        ).fetchall()
    except sqlite3.Error as exc:
        logger.exception("slot lookup failed", extra={"dentist_id": dentist_id, "day": day})
        raise SchedulingError("could not load the schedule, please retry") from exc

    booked = [(datetime.fromisoformat(s), datetime.fromisoformat(e)) for s, e in rows]
    step = timedelta(minutes=slot_minutes)
    cursor = datetime.combine(target, CLINIC_OPEN)
    close = datetime.combine(target, CLINIC_CLOSE)

    free: list[datetime] = []
    while cursor + step <= close:
        slot_end = cursor + step
        if all(slot_end <= start or cursor >= end for start, end in booked):
            free.append(cursor)
        cursor = slot_end
    return free
