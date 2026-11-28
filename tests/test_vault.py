"""AC1: contract endpoints, no plaintext in DB, rotation keeps old data readable."""
from sqlalchemy import select, text

from app.auth import Actor
from app.kms import FileKMS
from app.models import VaultRecord
from app.vault import detokenize, mask, tokenize

from conftest import make_token  # noqa: F401  (kept for symmetric imports)


def test_roundtrip_and_no_plaintext_in_table(env):
    db, _ = env
    token = tokenize(db, "phone", "13800138000")
    assert token.startswith("vlt:phone:")

    rows = db.execute(text("SELECT token, pii_type, nonce, ciphertext FROM vault_records")).all()
    blob = " ".join(str(part) for row in rows for part in row)
    assert "13800138000" not in blob  # direct table query cannot see plaintext

    actor = Actor(sub="r1", role="recruiter")
    assert detokenize(db, token, "verify applicant contact", actor=actor) == "13800138000"


def test_rotation_preserves_old_ciphertext(env):
    db, _ = env
    old_token = tokenize(db, "name", "李建国")
    new_version = FileKMS().rotate()
    new_token = tokenize(db, "name", "王秀英")

    actor = Actor(sub="r1", role="recruiter")
    assert detokenize(db, old_token, "pre-rotation record", actor=actor) == "李建国"
    assert detokenize(db, new_token, "post-rotation record", actor=actor) == "王秀英"

    record = db.execute(select(VaultRecord).where(VaultRecord.token == new_token)).scalar_one()
    assert record.key_version == new_version


def test_masking_examples():
    assert mask("phone", "13800138000") == "138****8000"
    assert mask("name", "王小明") == "王**"
    assert mask("id_card", "11010119900307561X") == "110101********561X"
    assert mask("bank_card", "6222021234567890").endswith("7890")
