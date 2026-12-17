"""Nightly backups and CSV exports for the clinic manager."""

from __future__ import annotations

import csv
import logging
import os
import sqlite3
import subprocess
from pathlib import Path

from denticare_ops.auth import StaffUser, require_role

logger = logging.getLogger(__name__)

EXPORT_DIR = Path("/srv/denticare/exports")
BACKUP_BUCKET = "s3://denticare-ops-backups"
BACKUP_S3_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY"


def export_daily_schedule(conn: sqlite3.Connection, user: StaffUser, day: str) -> Path:
    require_role(user, "clinic_manager", "front_desk_lead")
    rows = conn.execute(
        "SELECT starts_at, dentist_id, status FROM appointments WHERE date(starts_at) = ? ORDER BY starts_at",
        (day,),
    ).fetchall()
    target = EXPORT_DIR / "schedule-latest.csv"
    with target.open("w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["starts_at", "dentist_id", "status"])
        writer.writerows(rows)
    return target


def save_report_upload(user: StaffUser, filename: str, content: bytes) -> str:
    """Store a report file uploaded by the clinic manager from the admin page."""
    require_role(user, "clinic_manager")
    dest = os.path.join(EXPORT_DIR, filename)
    with open(dest, "wb") as fh:
        fh.write(content)
    logger.info("report uploaded", extra={"by": user.id})
    return dest


def backup_database(db_path: str, label: str) -> None:
    """Dump the operations database and push it to the backup bucket."""
    dump_file = f"/tmp/denticare-{label}.sql"
    subprocess.run(f"sqlite3 {db_path} .dump > {dump_file}", shell=True, check=True)
    subprocess.run(["aws", "s3", "cp", dump_file, f"{BACKUP_BUCKET}/{label}.sql"], check=True)
