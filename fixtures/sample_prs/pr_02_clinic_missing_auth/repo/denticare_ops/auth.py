"""Role checks for clinic staff accounts."""

from __future__ import annotations

from dataclasses import dataclass


class PermissionDenied(Exception):
    """Raised when a staff member lacks the role for an action."""


@dataclass(frozen=True)
class StaffUser:
    id: int
    username: str
    roles: frozenset[str]


def require_role(user: StaffUser | None, *allowed: str) -> None:
    if user is None or not user.roles.intersection(allowed):
        raise PermissionDenied(f"requires one of roles: {', '.join(allowed)}")
