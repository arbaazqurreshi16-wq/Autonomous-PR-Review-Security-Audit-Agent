"""Inventory queries used by the stock room tablet."""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass

from denticare_ops.auth import StaffUser, require_role

logger = logging.getLogger(__name__)

_LOW_STOCK_SQL = (
    "SELECT id, name, quantity, reorder_level FROM inventory_items WHERE quantity <= reorder_level"
)
_ALLOWED_CATEGORIES = frozenset({"consumables", "instruments", "ppe", "anaesthetics", "imaging"})


@dataclass(frozen=True)
class StockLevel:
    item_id: int
    name: str
    quantity: int
    reorder_level: int

    @property
    def shortfall(self) -> int:
        return max(self.reorder_level - self.quantity, 0)


class InventoryRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def _rows(self, sql: str, params: tuple = ()) -> list[StockLevel]:
        return [StockLevel(*row) for row in self.conn.execute(sql, params).fetchall()]

    def low_stock(self) -> list[StockLevel]:
        return self._rows(_LOW_STOCK_SQL)

    def low_stock_for_category(self, category: str) -> list[StockLevel]:
        if category not in _ALLOWED_CATEGORIES:
            raise ValueError(f"unknown inventory category {category!r}")
        return self._rows(_LOW_STOCK_SQL + " AND category = ?", (category,))

    def set_reorder_level(self, user: StaffUser, item_id: int, level: int) -> None:
        require_role(user, "clinic_manager", "inventory_lead")
        if level < 0:
            raise ValueError("reorder level must be >= 0")
        self.conn.execute("UPDATE inventory_items SET reorder_level = ? WHERE id = ?", (level, item_id))
        self.conn.commit()
