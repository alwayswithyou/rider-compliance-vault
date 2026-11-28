"""Consent capture and data-subject rights requests with SLA tracking."""
from __future__ import annotations

from datetime import datetime, timedelta

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select

from .audit import append
from .auth import Actor
from .db import get_db
from .errors import AppError
from .models import Consent, RightsRequest, utcnow
from .rbac import require_role

router = APIRouter(prefix="/api/v1", tags=["compliance"])

SLA_HOURS = {"view": 72, "correct": 72, "delete": 24, "portability": 168}


class ConsentIn(BaseModel):
    candidate_id: str
    version: str
    channel: str


class RightsIn(BaseModel):
    candidate_id: str
    request_type: str


@router.post("/consents")
def record_consent(body: ConsentIn, db=Depends(get_db), actor: Actor = Depends(require_role("admin", "recruiter", "ops"))):
    row = Consent(candidate_id=body.candidate_id, version=body.version, channel=body.channel)
    db.add(row)
    db.commit()
    append(db, actor.sub, "CONSENT_CAPTURE", body.candidate_id,
           {"version": body.version, "channel": body.channel}, role=actor.role)
    return {"id": row.id, "candidate_id": row.candidate_id, "version": row.version,
            "channel": row.channel, "created_at": row.created_at.isoformat()}


@router.post("/rights-requests")
def create_rights_request(body: RightsIn, db=Depends(get_db), actor: Actor = Depends(require_role("admin", "recruiter", "ops"))):
    if body.request_type not in SLA_HOURS:
        raise AppError(400, "invalid_type", f"Unsupported rights request: {body.request_type}")
    now = utcnow()
    row = RightsRequest(
        candidate_id=body.candidate_id,
        request_type=body.request_type,
        due_at=now + timedelta(hours=SLA_HOURS[body.request_type]),
    )
    db.add(row)
    db.commit()
    append(db, actor.sub, "RIGHTS_REQUEST", row.id,
           {"type": body.request_type, "due_at": row.due_at.isoformat()}, role=actor.role)
    return {"id": row.id, "type": row.request_type, "status": row.status,
            "created_at": row.created_at.isoformat(), "due_at": row.due_at.isoformat(),
            "sla_hours": SLA_HOURS[body.request_type]}


@router.get("/rights-requests/{request_id}")
def get_rights_request(request_id: str, db=Depends(get_db), actor: Actor = Depends(require_role("admin", "auditor", "recruiter"))):
    row = db.execute(select(RightsRequest).where(RightsRequest.id == request_id)).scalar_one_or_none()
    if row is None:
        raise AppError(404, "not_found", "Unknown rights request")
    overdue = utcnow() > row.due_at and row.completed_at is None
    return {"id": row.id, "candidate_id": row.candidate_id, "type": row.request_type,
            "status": row.status, "due_at": row.due_at.isoformat(), "overdue": overdue}
