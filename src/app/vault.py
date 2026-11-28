"""Tokenize / detokenize service implementing contract v1.

The database stores only an opaque token plus AES-256-GCM ciphertext. A direct
``SELECT`` on the table cannot reveal the original value.
"""
from __future__ import annotations

import os
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select

from .audit import append
from .errors import AppError
from .kms import get_kms
from .models import VaultRecord

ALLOWED_TYPES = {"name", "phone", "id_card", "bank_card", "address", "chat"}
DETOKENIZE_ROLES = {"admin", "recruiter", "station_chief"}
TOKENIZE_ROLES = {"admin", "recruiter", "station_chief", "ops"}


def encrypt_value(key: bytes, value: str) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, value.encode("utf-8"), None)


def decrypt_value(key: bytes, nonce: bytes, ciphertext: bytes) -> str:
    return AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8")


def tokenize(db, pii_type: str, value: str, kms=None) -> str:
    if pii_type not in ALLOWED_TYPES:
        raise AppError(400, "invalid_type", f"Unsupported PII type: {pii_type}")
    if not isinstance(value, str) or not value:
        raise AppError(400, "invalid_value", "value must be a non-empty string")
    kms = kms or get_kms()
    nonce, ciphertext = encrypt_value(kms.get_key(), value)
    token = f"vlt:{pii_type}:{uuid.uuid4().hex}"
    db.add(VaultRecord(token=token, pii_type=pii_type, nonce=nonce,
                       ciphertext=ciphertext, key_version=kms.active_version))
    db.commit()
    return token


def _deny(db, actor_name: str, role: str, token: str, code: str, message: str, status: int):
    append(db, actor_name, "DETOKENIZE_DENIED", token, {"reason_code": code, "role": role}, role=role)
    raise AppError(status, code, message)


def detokenize(db, token: str, reason: str | None, actor=None, kms=None) -> str:
    actor_name = actor.sub if actor else "anonymous"
    role = actor.role if actor else "none"
    # Permission check first; both denials are written to the audit chain.
    if role not in DETOKENIZE_ROLES:
        _deny(db, actor_name, role, token, "forbidden", "This role cannot reveal full PII", 403)
    if not reason or len(reason.strip()) < 4:
        _deny(db, actor_name, role, token, "reason_required", "A concrete reason (>=4 chars) is required", 400)

    record = db.execute(select(VaultRecord).where(VaultRecord.token == token)).scalar_one_or_none()
    if record is None:
        _deny(db, actor_name, role, token, "not_found", "Unknown token", 404)

    kms = kms or get_kms()
    plaintext = decrypt_value(kms.get_key(record.key_version), record.nonce, record.ciphertext)
    append(db, actor_name, "DETOKENIZE", token,
           {"reason": reason, "pii_type": record.pii_type, "key_version": record.key_version}, role=role)
    return plaintext


def mask(pii_type: str, value: str) -> str:
    if pii_type == "phone" and len(value) >= 7:
        return value[:3] + "****" + value[-4:]
    if pii_type == "name":
        return value[:1] + "*" * max(1, len(value) - 1)
    if pii_type == "id_card" and len(value) >= 10:
        return value[:6] + "*" * 8 + value[-4:]
    if pii_type == "bank_card" and len(value) >= 4:
        return "****" + value[-4:]
    if pii_type == "address" and len(value) > 6:
        return value[:6] + "****"
    return "****"
