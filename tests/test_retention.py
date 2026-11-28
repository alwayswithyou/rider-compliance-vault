"""AC5: fast-forward cleanup, immediate consent withdrawal, deletion ledger."""
from datetime import datetime, timedelta
from uuid import uuid4

from sqlalchemy import select

from app.models import Candidate, ChatMessage, Consent, DeletionLedger, VaultRecord, utcnow
from app.retention import cleanup, withdraw_consent
from app.vault import tokenize


def test_cleanup_fast_forward(env):
    db, _ = env
    now = utcnow()
    rejected_id = str(uuid4())
    db.add(Candidate(id=rejected_id, city="A", station_id="S1", status="rejected",
                     name_token="vlt:name:old", updated_at=now - timedelta(days=95),
                     created_at=now - timedelta(days=100)))
    db.add(ChatMessage(id=str(uuid4()), candidate_id=rejected_id,
                       redacted_text="〔PHONE_1〕", created_at=now - timedelta(days=35)))
    db.commit()

    result = cleanup(db, now)
    assert result["candidates_anonymized"] == 1
    assert result["chats_deleted"] == 1

    candidate = db.execute(select(Candidate).where(Candidate.id == rejected_id)).scalar_one()
    assert candidate.name_token is None and candidate.birth_ym is None
    assert candidate.area_text == "〔已匿名化〕"
    ledger = db.execute(select(DeletionLedger)).scalars().all()
    assert len(ledger) == 2


def test_consent_withdrawal_is_immediate(env):
    db, _ = env
    candidate_id = str(uuid4())
    name_token = tokenize(db, "name", "李建国")
    phone_token = tokenize(db, "phone", "13800138000")
    raw_token = tokenize(db, "chat", "原始对话内容")
    db.add(Candidate(id=candidate_id, city="A", station_id="S1",
                     name_token=name_token, phone_token=phone_token,
                     consent_version="v1", consent_at=utcnow()))
    db.add(ChatMessage(id=str(uuid4()), candidate_id=candidate_id,
                       redacted_text="〔PHONE_1〕", raw_token=raw_token))
    db.add(Consent(candidate_id=candidate_id, version="v1", channel="h5"))
    db.commit()

    result = withdraw_consent(db, candidate_id)
    assert result["deleted"] is True

    remaining = db.execute(select(VaultRecord).where(VaultRecord.token.in_(
        [name_token, phone_token, raw_token]))).scalars().all()
    assert remaining == []
    consent = db.execute(select(Consent).where(Consent.candidate_id == candidate_id)).scalar_one()
    assert consent.withdrawn_at is not None
    assert db.execute(select(DeletionLedger)).scalars().all()


def test_minor_records_removed_within_24h(env):
    db, _ = env
    now = utcnow()
    minor_id = str(uuid4())
    db.add(Candidate(id=minor_id, city="A", station_id="S1", status="collecting",
                     birth_ym=f"{now.year - 10}-06", name_token="vlt:name:minor",
                     created_at=now - timedelta(hours=48)))
    adult_id = str(uuid4())
    db.add(Candidate(id=adult_id, city="A", station_id="S1", status="collecting",
                     birth_ym=f"{now.year - 30}-06", name_token="vlt:name:adult",
                     created_at=now - timedelta(hours=48)))
    db.commit()

    result = cleanup(db, now)
    assert result["minors_anonymized"] == 1
    minor = db.execute(select(Candidate).where(Candidate.id == minor_id)).scalar_one()
    adult = db.execute(select(Candidate).where(Candidate.id == adult_id)).scalar_one()
    assert minor.name_token is None
    assert adult.name_token == "vlt:name:adult"
