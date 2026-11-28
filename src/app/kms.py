"""Pluggable KMS adapter layer: file-backed local keys and a HashiCorp Vault adapter.

Keys never live in the database. A key ring with monotonically increasing
versions makes rotation safe: old ciphertext keeps its ``key_version`` and
stays decryptable.
"""
from __future__ import annotations

import base64
import json
import os
import urllib.request
from pathlib import Path
from typing import Protocol

from .config import settings


class KMS(Protocol):
    @property
    def active_version(self) -> int: ...

    def get_key(self, version: int | None = None) -> bytes: ...

    def rotate(self) -> int: ...


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text)


class FileKMS:
    """Local development KMS: AES keys in a JSON file outside the database."""

    def __init__(self, path: str | None = None):
        self.path = Path(path or settings.kms_key_file)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self._save({"active_version": 1, "keys": {"1": _b64e(os.urandom(32))}})

    def _load(self) -> dict:
        return json.loads(self.path.read_text(encoding="utf-8"))

    def _save(self, data: dict) -> None:
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    @property
    def active_version(self) -> int:
        return int(self._load()["active_version"])

    def get_key(self, version: int | None = None) -> bytes:
        data = self._load()
        v = int(version or data["active_version"])
        return _b64d(data["keys"][str(v)])

    def rotate(self) -> int:
        data = self._load()
        new_version = max(int(v) for v in data["keys"]) + 1
        data["keys"][str(new_version)] = _b64e(os.urandom(32))
        data["active_version"] = new_version
        self._save(data)
        return new_version


class VaultKMS:
    """HashiCorp Vault KV-v2 adapter (same interface as FileKMS).

    Requires VAULT_ADDR / VAULT_TOKEN. No live Vault is needed for local tests.
    """

    def __init__(self, addr: str | None = None, token: str | None = None,
                 mount: str = "secret", secret_path: str = "pii-vault"):
        self.addr = (addr or settings.vault_addr).rstrip("/")
        self.token = token or settings.vault_token
        self.url = f"{self.addr}/v1/{mount}/data/{secret_path}"
        self._cache = self._read()

    def _headers(self) -> dict:
        return {"X-Vault-Token": self.token, "Content-Type": "application/json"}

    def _read(self) -> dict:
        req = urllib.request.Request(self.url, headers=self._headers(), method="GET")
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))["data"]["data"]

    def _write(self, data: dict) -> None:
        body = json.dumps({"data": data}).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, headers=self._headers(), method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()

    @property
    def active_version(self) -> int:
        return int(self._cache["active_version"])

    def get_key(self, version: int | None = None) -> bytes:
        v = int(version or self.active_version)
        return _b64d(self._cache["keys"][str(v)])

    def rotate(self) -> int:
        new_version = max(int(v) for v in self._cache["keys"]) + 1
        self._cache["keys"][str(new_version)] = _b64e(os.urandom(32))
        self._cache["active_version"] = new_version
        self._write(self._cache)
        return new_version


def get_kms() -> KMS:
    return VaultKMS() if settings.vault_addr else FileKMS()
