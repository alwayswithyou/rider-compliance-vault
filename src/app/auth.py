"""Minimal HS256 JWT for the employee side (contract v1: Bearer JWT).

Candidate side uses a session token; the vault endpoints are employee-only.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass

from fastapi import Header

from .config import settings
from .errors import AppError


@dataclass(frozen=True)
class Actor:
    sub: str
    role: str
    city: str | None = None
    station_id: str | None = None


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def encode_jwt(payload: dict, secret: str | None = None, expires_in: int = 3600) -> str:
    body = dict(payload)
    body.setdefault("exp", int(time.time()) + expires_in)
    head = _b64e(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claim = _b64e(json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode())
    signing = f"{head}.{claim}".encode("ascii")
    sig = _b64e(hmac.new((secret or settings.jwt_secret).encode(), signing, hashlib.sha256).digest())
    return f"{head}.{claim}.{sig}"


def decode_jwt(token: str, secret: str | None = None) -> dict:
    try:
        head, claim, sig = token.split(".")
        signing = f"{head}.{claim}".encode("ascii")
        expected = _b64e(hmac.new((secret or settings.jwt_secret).encode(), signing, hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            raise AppError(401, "unauthorized", "Invalid JWT signature")
        payload = json.loads(_b64d(claim))
        if int(payload.get("exp", 0)) < int(time.time()):
            raise AppError(401, "unauthorized", "JWT expired")
        return payload
    except AppError:
        raise
    except Exception as exc:  # noqa: BLE001 - malformed token is an auth failure
        raise AppError(401, "unauthorized", f"Malformed JWT: {type(exc).__name__}") from exc


def actor_from_header(authorization: str | None = Header(default=None)) -> Actor:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise AppError(401, "unauthorized", "Bearer JWT required")
    payload = decode_jwt(authorization.split(None, 1)[1])
    return Actor(
        sub=str(payload.get("sub", "unknown")),
        role=str(payload.get("role", "viewer")),
        city=payload.get("city"),
        station_id=payload.get("station_id"),
    )
