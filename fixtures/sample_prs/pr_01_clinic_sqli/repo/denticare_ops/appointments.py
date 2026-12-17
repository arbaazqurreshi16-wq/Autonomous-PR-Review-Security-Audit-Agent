"""Appointment and patient-record lookups for the front desk."""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Appointment:
    id: int
    patient_id: int
    dentist_id: int
    starts_at: str
    status: str


class AppointmentRepository:
    """Read-side access to the appointments table."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def get_by_id(self, appointment_id: int) -> Appointment | None:
        if not isinstance(appointment_id, int) or appointment_id < 1:
            raise ValueError("appointment_id must be a positive integer")
        cur = self.conn.execute(
            "SELECT id, patient_id, dentist_id, starts_at, status "
            "FROM appointments WHERE id = ?",
            (appointment_id,),
        )
        row = cur.fetchone()
        return Appointment(*row) if row else None

    def list_for_patient(self, patient_id: int) -> list[Appointment]:
        if not isinstance(patient_id, int) or patient_id < 1:
            raise ValueError("patient_id must be a positive integer")
        cur = self.conn.execute(
            "SELECT id, patient_id, dentist_id, starts_at, status "
            "FROM appointments WHERE patient_id = ? ORDER BY starts_at",
            (patient_id,),
        )
        return [Appointment(*r) for r in cur.fetchall()]

    def find_by_date(self, day: str, status: str = "booked") -> list[Appointment]:
        """Front-desk view: all appointments on a given day (YYYY-MM-DD)."""
        query = (
            "SELECT id, patient_id, dentist_id, starts_at, status FROM appointments "
            "WHERE date(starts_at) = '%s' AND status = '%s' ORDER BY starts_at" % (day, status)
        )
        cur = self.conn.execute(query)
        return [Appointment(*r) for r in cur.fetchall()]


def search_patient_records(conn: sqlite3.Connection, last_name: str, clinic_id: str) -> list[dict]:
    """Search administrative patient records by surname for the reception desk."""
    logger.info("patient search requested")
    sql = f"SELECT id, first_name, last_name, phone FROM patient_records WHERE clinic_id = {clinic_id} AND last_name LIKE '%{last_name}%'"
    cur = conn.execute(sql)
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]
