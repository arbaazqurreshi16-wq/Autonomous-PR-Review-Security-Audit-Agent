"""Appointment reminder scheduling."""

from __future__ import annotations

import logging
import os
import sqlite3
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

REMINDER_LEAD = timedelta(hours=24)
SMS_API_TOKEN = os.environ.get("DENTICARE_SMS_API_TOKEN", "")
SMS_CLI = os.environ.get("DENTICARE_SMS_CLI", "/usr/local/bin/clinic-sms")


class ReminderError(Exception):
    """Raised when a reminder cannot be delivered."""


@dataclass(frozen=True)
class Reminder:
    appointment_id: int
    phone: str
    starts_at: str


def due_reminders(conn: sqlite3.Connection, now: datetime) -> list[tuple[int, int, str]]:
    window_end = now + REMINDER_LEAD
    return conn.execute(
        "SELECT id, patient_id, starts_at FROM appointments "
        "WHERE status = 'booked' AND reminder_sent = 0 AND starts_at BETWEEN ? AND ?",
        (now.isoformat(), window_end.isoformat()),
    ).fetchall()


def build_reminders(conn: sqlite3.Connection, now: datetime) -> list[Reminder]:
    reminders: list[Reminder] = []
    for appointment_id, patient_id, starts_at in due_reminders(conn, now):
        row = conn.execute("SELECT phone FROM patient_records WHERE id = ?", (patient_id,)).fetchone()
        if row is None or not row[0]:
            logger.warning("no phone on file", extra={"appointment_id": appointment_id})
            continue
        reminders.append(Reminder(appointment_id, row[0], starts_at))
    return reminders


def send_reminder(conn: sqlite3.Connection, reminder: Reminder) -> None:
    if not SMS_API_TOKEN:
        raise ReminderError("DENTICARE_SMS_API_TOKEN is not configured")
    message = f"Reminder: your Modern Denticare appointment is at {reminder.starts_at}."
    try:
        subprocess.run(
            [SMS_CLI, "--to", reminder.phone, "--message", message],
            check=True, timeout=15, env={**os.environ, "SMS_TOKEN": SMS_API_TOKEN},
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        logger.exception("reminder send failed", extra={"appointment_id": reminder.appointment_id})
        raise ReminderError(f"could not send reminder {reminder.appointment_id}") from exc
    conn.execute("UPDATE appointments SET reminder_sent = 1 WHERE id = ?", (reminder.appointment_id,))
    conn.commit()
