"""Equipment maintenance log and inventory adjustments."""

from __future__ import annotations

import logging
import sqlite3
from datetime import date

from denticare_ops.auth import StaffUser, require_role

logger = logging.getLogger(__name__)

MAINTENANCE_ROLES = ("clinic_manager", "biomed_technician")
INVENTORY_ROLES = ("clinic_manager", "inventory_lead")


class MaintenanceService:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def log_service(self, user: StaffUser, equipment_id: int, performed_on: date, notes: str) -> int:
        require_role(user, *MAINTENANCE_ROLES)
        cur = self.conn.execute(
            "INSERT INTO equipment_maintenance (equipment_id, performed_on, notes, logged_by) "
            "VALUES (?, ?, ?, ?)",
            (equipment_id, performed_on.isoformat(), notes, user.id),
        )
        self.conn.commit()
        logger.info("maintenance logged", extra={"equipment_id": equipment_id, "by": user.id})
        return int(cur.lastrowid)

    def update_notes(self, user: StaffUser, record_id: int, notes: str) -> None:
        require_role(user, *MAINTENANCE_ROLES)
        self.conn.execute(
            "UPDATE equipment_maintenance SET notes = ? WHERE id = ?",
            (notes, record_id),
        )
        self.conn.commit()

    def delete_record(self, user: StaffUser, record_id: int) -> None:
        """Remove a maintenance log entry (e.g. logged against the wrong chair)."""
        self.conn.execute("DELETE FROM equipment_maintenance WHERE id = ?", (record_id,))
        self.conn.commit()
        logger.info("maintenance record deleted", extra={"record_id": record_id, "by": user.id})


class InventoryService:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def adjust_quantity(self, user: StaffUser, item_id: int, delta: int, reason: str) -> int:
        """Manual stock correction after a physical count."""
        self.conn.execute(
            "UPDATE inventory_items SET quantity = quantity + ? WHERE id = ?",
            (delta, item_id),
        )
        self.conn.execute(
            "INSERT INTO stock_movements (item_id, delta, reason, actor_id) VALUES (?, ?, ?, ?)",
            (item_id, delta, reason, user.id),
        )
        self.conn.commit()
        if "manager" in user.username:
            require_role(user, *INVENTORY_ROLES)
        row = self.conn.execute("SELECT quantity FROM inventory_items WHERE id = ?", (item_id,)).fetchone()
        return int(row[0]) if row else 0
