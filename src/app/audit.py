"""Append-only audit log with a SHA-256 hash chain and tamper detection."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta

from sqlalchemy import select

from .config import settings
from .models import AuditAlert, AuditLog, utcnow

GENESIS = "0" * 64
SENSITIVE_ACTIONS = {"VIEW_FULL", "EXPORT", "DETOKENIZE"}


def canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def row_hash(prev_hash: str, payload: dict) -> str:
    return hashlib.sha256((prev_hash + canonical(payload)).encode("utf-8")).hexdigest()


def _payload(ts: datetime, actor: str, role: str, action: str, target: str, detail: dict) -> dict:
    return {
        "ts": ts.isoformat(),
        "actor": actor,
        "role": role,
        "action": action,
        "target": target,
        "detail": detail or {},
    }


def append(db, actor: str, action: str, target: str = "", detail: dict | None = None,
           role: str = "system", ts: datetime | None = None) -> AuditLog:
    ts = ts or utcnow()
    last = db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).scalar_one_or_none()
    prev = last.hash if last else GENESIS
    payload = _payload(ts, actor, role, action, target, detail)
    row = AuditLog(
        ts=ts, actor=actor, role=role, action=action, target=target,
        detail=detail or {}, prev_hash=prev, hash=row_hash(prev, payload),
    )
    db.add(row)
    db.commit()
    _check_anomaly(db, actor, action, ts)
    return row


def _check_anomaly(db, actor: str, action: str, now: datetime) -> None:
    if action not in SENSITIVE_ACTIONS:
        return
    since = now - timedelta(minutes=settings.anomaly_window_minutes)
    count = len(db.execute(
        select(AuditLog.id).where(
            AuditLog.actor == actor,
            AuditLog.action.in_(SENSITIVE_ACTIONS),
            AuditLog.ts >= since,
        )
    ).all())
    if count > settings.anomaly_view_threshold:
        db.add(AuditAlert(
            actor=actor,
            rule="burst_view_export",
            detail={"count": count, "window_minutes": settings.anomaly_window_minutes},
        ))
        db.commit()


def verify_session(db) -> dict:
    """Recompute every row hash and the chain links. Pinpoints the first bad row."""
    rows = db.execute(select(AuditLog).order_by(AuditLog.id)).scalars().all()
    issues: list[dict] = []
    prev = GENESIS
    for row in rows:
        payload = _payload(row.ts, row.actor, row.role, row.action, row.target, row.detail)
        if row_hash(prev, payload) != row.hash:
            issues.append({"id": row.id, "kind": "hash_mismatch", "action": row.action,
                           "actor": row.actor, "detail": "row content does not match stored hash"})
        if row.prev_hash != prev:
            issues.append({"id": row.id, "kind": "chain_break",
                           "detail": f"prev_hash={row.prev_hash}, expected={prev}"})
        prev = row.hash
    return {
        "ok": not issues,
        "rows": len(rows),
        "issues": issues,
        "first_tampered_id": issues[0]["id"] if issues else None,
    }
