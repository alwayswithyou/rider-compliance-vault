"""AC3 + AC4: denials are audited; tampering is pinpointed by the hash chain."""
from sqlalchemy import select, text

from app.audit import append, verify_session
from app.auth import Actor
from app.models import AuditAlert, AuditLog
from app.vault import detokenize, tokenize


def test_tampered_row_is_identified(env):
    db, _ = env
    append(db, "alice", "VIEW", "c1")
    append(db, "alice", "EXPORT", "c1")
    append(db, "bob", "VIEW", "c2")
    assert verify_session(db)["ok"] is True

    db.execute(text("UPDATE audit_logs SET detail=:d WHERE id=2"), {"d": '{"patched":true}'})
    db.commit()

    report = verify_session(db)
    assert report["ok"] is False
    assert report["first_tampered_id"] == 2
    assert any(i["kind"] == "hash_mismatch" for i in report["issues"])


def test_detokenize_denials_are_audited(env):
    db, _ = env
    token = tokenize(db, "phone", "13800138000")

    try:
        detokenize(db, token, "contact applicant", actor=Actor(sub="auditor-1", role="auditor"))
    except Exception as exc:
        assert getattr(exc, "code", None) == "forbidden"
    else:
        raise AssertionError("auditor must not detokenize")

    try:
        detokenize(db, token, "", actor=Actor(sub="recruiter-1", role="recruiter"))
    except Exception as exc:
        assert getattr(exc, "code", None) == "reason_required"
    else:
        raise AssertionError("reason is mandatory")

    denials = db.execute(
        select(AuditLog).where(AuditLog.action == "DETOKENIZE_DENIED")
    ).scalars().all()
    assert len(denials) == 2
    assert {d.detail["reason_code"] for d in denials} == {"forbidden", "reason_required"}
    assert verify_session(db)["ok"] is True


def test_anomaly_alert_on_burst(env, monkeypatch):
    db, _ = env
    monkeypatch.setattr("app.audit.settings.anomaly_view_threshold", 2)
    for _ in range(3):
        append(db, "burst-user", "VIEW_FULL", "c1")
    alerts = db.execute(select(AuditAlert)).scalars().all()
    assert len(alerts) >= 1
    assert alerts[0].rule == "burst_view_export"
