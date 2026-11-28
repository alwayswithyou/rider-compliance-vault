"""Field-level retention, anonymization, consent withdrawal and deletion ledger."""
from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import delete, select

from .audit import append
from .config import settings
from .models import Candidate, ChatMessage, Consent, DeletionLedger, VaultRecord, utcnow


def _ledger(db, entity: str, entity_id: str, action: str, reason: str, actor: str = "system") -> None:
    db.add(DeletionLedger(entity=entity, entity_id=entity_id, action=action,
                          reason=reason, actor=actor))
    db.commit()


def _anonymize_candidate(candidate: Candidate, reason: str) -> None:
    candidate.name_token = None
    candidate.phone_token = None
    candidate.birth_ym = None
    candidate.area_text = "〔已匿名化〕"
    candidate.experience_text = ""
    candidate.updated_at = utcnow()


def cleanup(db, now: datetime | None = None) -> dict:
    """Time-travel friendly: pass ``now`` to simulate a fast-forwarded clock."""
    now = now or utcnow()
    result = {"candidates_anonymized": 0, "chats_deleted": 0, "minors_anonymized": 0}

    rejected_before = now - timedelta(days=settings.rejected_candidate_days)
    rejected = db.execute(
        select(Candidate).where(Candidate.status == "rejected", Candidate.updated_at <= rejected_before)
    ).scalars().all()
    for candidate in rejected:
        _anonymize_candidate(candidate, "retention_rejected")
        _ledger(db, "candidate", candidate.id, "anonymize",
                f"rejected candidate past {settings.rejected_candidate_days}d")
        result["candidates_anonymized"] += 1
        append(db, "system", "RETENTION_CLEANUP", candidate.id, {"policy": "rejected_90d"}, ts=now)

    chat_before = now - timedelta(days=settings.chat_transcript_days)
    chats = db.execute(select(ChatMessage).where(ChatMessage.created_at <= chat_before)).scalars().all()
    for chat in chats:
        _ledger(db, "chat_message", chat.id, "delete",
                f"transcript past {settings.chat_transcript_days}d")
        if chat.raw_token:
            token_row = db.execute(select(VaultRecord).where(VaultRecord.token == chat.raw_token)).scalar_one_or_none()
            if token_row:
                db.delete(token_row)
        db.delete(chat)
        db.commit()
        result["chats_deleted"] += 1

    minor_before = now - timedelta(hours=settings.minor_hours)
    minor_cutoff_year = now.year - 18
    minors = db.execute(select(Candidate).where(Candidate.birth_ym.isnot(None))).scalars().all()
    for candidate in minors:
        try:
            birth_year = int(candidate.birth_ym[:4])
        except (ValueError, TypeError):
            continue
        if birth_year < minor_cutoff_year or candidate.created_at > minor_before:
            continue
        _anonymize_candidate(candidate, "minor_24h")
        _ledger(db, "candidate", candidate.id, "anonymize", "minor information must be removed within 24h")
        result["minors_anonymized"] += 1
        append(db, "system", "MINOR_CLEANUP", candidate.id, {"policy": "minor_24h"}, ts=now)
    return result


def withdraw_consent(db, candidate_id: str, actor: str = "candidate") -> dict:
    """Consent withdrawal deletes PII immediately (not at the next retention run)."""
    candidate = db.execute(select(Candidate).where(Candidate.id == candidate_id)).scalar_one_or_none()
    if candidate is None:
        from .errors import AppError
        raise AppError(404, "not_found", "Unknown candidate")

    for field in ("name_token", "phone_token"):
        token = getattr(candidate, field)
        if token:
            row = db.execute(select(VaultRecord).where(VaultRecord.token == token)).scalar_one_or_none()
            if row:
                db.delete(row)
            _ledger(db, "vault_token", token, "delete", "consent withdrawn", actor)
            setattr(candidate, field, None)
    candidate.birth_ym = None
    candidate.area_text = "〔已撤回同意〕"
    candidate.experience_text = ""

    chats = db.execute(select(ChatMessage).where(ChatMessage.candidate_id == candidate_id)).scalars().all()
    for chat in chats:
        if chat.raw_token:
            row = db.execute(select(VaultRecord).where(VaultRecord.token == chat.raw_token)).scalar_one_or_none()
            if row:
                db.delete(row)
        db.delete(chat)
    db.commit()

    consent = db.execute(
        select(Consent).where(Consent.candidate_id == candidate_id).order_by(Consent.created_at.desc())
    ).scalar_one_or_none()
    if consent:
        consent.withdrawn_at = utcnow()
    _ledger(db, "candidate", candidate_id, "delete", "consent withdrawn", actor)
    append(db, actor, "CONSENT_WITHDRAW", candidate_id, {"immediate": True}, role=actor)
    return {"candidate_id": candidate_id, "deleted": True, "at": utcnow().isoformat()}
