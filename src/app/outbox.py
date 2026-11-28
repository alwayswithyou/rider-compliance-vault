"""Outbox events with HMAC-SHA256 signatures (contract v1)."""
from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import datetime

from .config import settings
from .models import OutboxEvent

EVENT_TYPES = {
    "candidate.created", "candidate.updated", "candidate.completed",
    "booking.created", "booking.cancelled", "handoff.requested",
}


def sign(payload: dict) -> str:
    body = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hmac.new(settings.webhook_secret.encode(), body, hashlib.sha256).hexdigest()


def emit(db, event_type: str, payload: dict) -> OutboxEvent:
    if event_type not in EVENT_TYPES:
        raise ValueError(f"Unsupported event type: {event_type}")
    row = OutboxEvent(id=str(uuid.uuid4()), event_type=event_type, payload=payload)
    db.add(row)
    db.commit()
    return row
