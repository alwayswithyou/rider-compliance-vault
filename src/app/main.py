"""FastAPI application for task 5/5 — data security and compliance module."""
from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import Depends, FastAPI, Query
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel
from sqlalchemy import select
from starlette.exceptions import HTTPException as StarletteHTTPException

from .audit import append, verify_session
from .auth import Actor, actor_from_header
from .compliance import router as compliance_router
from .db import get_db, init_db
from .errors import AppError, app_error_handler, http_error_handler, validation_error_handler
from .models import Approval, Candidate, OutboxEvent
from .outbox import EVENT_TYPES, emit, sign
from .rbac import assert_scope, require_approval, require_role
from .redaction import redact
from .retention import cleanup, withdraw_consent
from .vault import TOKENIZE_ROLES, detokenize, mask, tokenize

@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="Rider Recruitment — Data Security & Compliance Module",
    version="0.1.0",
    description="Task 5/5 of the shared API contract v1. Synthetic data only.",
    lifespan=lifespan,
)

app.add_exception_handler(AppError, app_error_handler)
app.add_exception_handler(RequestValidationError, validation_error_handler)
app.add_exception_handler(StarletteHTTPException, http_error_handler)
app.include_router(compliance_router)


class TokenizeIn(BaseModel):
    type: str
    value: str


class DetokenizeIn(BaseModel):
    token: str
    reason: str | None = None


class RedactIn(BaseModel):
    text: str


class WithdrawIn(BaseModel):
    candidate_id: str


class OutboxIn(BaseModel):
    event_type: str
    payload: dict


@app.get("/health")
def health():
    return {"status": "ok", "service": "compliance-vault"}


@app.post("/api/v1/vault/tokenize")
def api_tokenize(body: TokenizeIn, db=Depends(get_db), actor: Actor = Depends(require_role(*TOKENIZE_ROLES))):
    token = tokenize(db, body.type, body.value)
    append(db, actor.sub, "TOKENIZE", token, {"type": body.type}, role=actor.role)
    return {"token": token}


@app.post("/api/v1/vault/detokenize")
def api_detokenize(body: DetokenizeIn, db=Depends(get_db), actor: Actor = Depends(actor_from_header)):
    value = detokenize(db, body.token, body.reason, actor=actor)
    return {"value": value}


@app.post("/api/v1/redact")
def api_redact(body: RedactIn, db=Depends(get_db), actor: Actor = Depends(require_role("admin", "recruiter", "ops"))):
    text, spans = redact(body.text)
    append(db, actor.sub, "REDACT", "", {"span_count": len(spans)}, role=actor.role)
    return {"redacted": text, "spans": [{"type": s.type, "token": s.token} for s in spans]}


@app.get("/api/v1/candidates")
def list_candidates(city: str | None = None, station_id: str | None = None,
                    db=Depends(get_db), actor: Actor = Depends(require_role("recruiter", "station_chief", "ops", "admin", "auditor"))):
    assert_scope(actor, city, station_id)
    query = select(Candidate)
    if city:
        query = query.where(Candidate.city == city)
    if station_id:
        query = query.where(Candidate.station_id == station_id)
    rows = db.execute(query.limit(100)).scalars().all()
    return [{"id": r.id, "city": r.city, "station_id": r.station_id,
             "name": mask("name", "张某某") if r.name_token else None,
             "phone": "138****8000" if r.phone_token else None,
             "status": r.status} for r in rows]


@app.get("/api/v1/candidates/{candidate_id}/full")
def candidate_full(candidate_id: str, reason: str = Query(default="on-site verification"),
                   db=Depends(get_db), actor: Actor = Depends(require_role("recruiter", "station_chief", "admin"))):
    require_approval(db, actor, "VIEW_FULL", candidate_id)
    candidate = db.execute(select(Candidate).where(Candidate.id == candidate_id)).scalar_one_or_none()
    if candidate is None:
        raise AppError(404, "not_found", "Unknown candidate")
    assert_scope(actor, candidate.city, candidate.station_id)
    values = {}
    for field in ("name_token", "phone_token"):
        token = getattr(candidate, field)
        if token:
            values[field.replace("_token", "")] = detokenize(db, token, reason, actor=actor)
    append(db, actor.sub, "VIEW_FULL", candidate_id, {"reason": reason}, role=actor.role)
    return {"id": candidate_id, **values}


@app.post("/api/v1/exports")
def export_candidates(city: str, db=Depends(get_db),
                      actor: Actor = Depends(require_role("admin", "ops"))):
    require_approval(db, actor, "EXPORT", city)
    assert_scope(actor, city, None)
    rows = db.execute(select(Candidate).where(Candidate.city == city).limit(100)).scalars().all()
    append(db, actor.sub, "EXPORT", city, {"rows": len(rows)}, role=actor.role)
    return {"city": city, "rows": len(rows), "format": "csv-ready-token-view"}


@app.post("/api/v1/retention/run")
def run_retention(body: dict | None = None, db=Depends(get_db), actor: Actor = Depends(require_role("admin"))):
    now = None
    if body and body.get("now"):
        now = datetime.fromisoformat(body["now"])
    result = cleanup(db, now)
    append(db, actor.sub, "RETENTION_RUN", "", result, role=actor.role)
    return result


@app.post("/api/v1/consents/withdraw")
def api_withdraw(body: WithdrawIn, db=Depends(get_db), actor: Actor = Depends(actor_from_header)):
    return withdraw_consent(db, body.candidate_id, actor.sub)


@app.get("/api/v1/audit/verify")
def api_audit_verify(db=Depends(get_db), actor: Actor = Depends(require_role("admin", "auditor"))):
    return verify_session(db)


@app.post("/api/v1/outbox/events")
def api_emit_event(body: OutboxIn, db=Depends(get_db), actor: Actor = Depends(require_role("admin", "ops"))):
    if body.event_type not in EVENT_TYPES:
        raise AppError(400, "invalid_type", "Unsupported event type")
    row = emit(db, body.event_type, body.payload)
    append(db, actor.sub, "OUTBOX_EMIT", row.id, {"event_type": body.event_type}, role=actor.role)
    return {"id": row.id, "event_type": row.event_type, "signature": sign(body.payload)}
