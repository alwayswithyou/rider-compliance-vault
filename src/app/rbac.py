"""RBAC as FastAPI dependencies: 5 roles x city/station data scope."""
from __future__ import annotations

from fastapi import Depends
from sqlalchemy import select

from .auth import Actor, actor_from_header
from .errors import AppError
from .models import Approval, utcnow

ROLES = {"recruiter", "station_chief", "ops", "admin", "auditor"}


def require_role(*roles: str):
    allowed = set(roles)

    def dependency(actor: Actor = Depends(actor_from_header)) -> Actor:
        if actor.role not in allowed:
            raise AppError(403, "forbidden", f"Role '{actor.role}' is not allowed here")
        return actor

    return dependency


def assert_scope(actor: Actor, city: str | None = None, station_id: str | None = None) -> None:
    """Deny cross-city / cross-station reads. ``None`` in the token means 'all'."""
    if actor.city is not None and actor.city != "*" and city is not None and actor.city != city:
        raise AppError(403, "forbidden", f"City scope denied for {actor.sub}")
    if (actor.station_id is not None and actor.station_id != "*"
            and station_id is not None and actor.station_id != station_id):
        raise AppError(403, "forbidden", f"Station scope denied for {actor.sub}")


def require_approval(db, actor: Actor, action: str, target: str) -> Approval:
    """Full-info view and export require a non-expired approval record."""
    record = db.execute(
        select(Approval).where(
            Approval.actor == actor.sub,
            Approval.action == action,
            Approval.target == target,
            Approval.expires_at > utcnow(),
        )
    ).scalar_one_or_none()
    if record is None:
        raise AppError(403, "approval_required", f"Approval required for {action} on {target}")
    return record
