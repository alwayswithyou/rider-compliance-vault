# Rider Compliance Vault

Task 5/5 — **数据安全与合规模块** for the rider-recruitment Agent platform, implemented against the shared **API contract v1**.

This is runnable code, not a slide deck. It contains a FastAPI service, a field-level PII vault, a Chinese redaction SDK, RBAC dependencies, a tamper-evident audit chain, retention/consent jobs, OpenAPI export, 240 synthetic QA samples, and a one-command test suite. **Only synthetic data is shipped.**

## Quick start

```bash
cp .env.example .env           # change both secrets
docker compose up --build -d
curl http://localhost:8000/health
open http://localhost:8000/docs
```

Stack: Python 3.12 / FastAPI · PostgreSQL 16 (`pg8000` driver) · Redis 7.2 · MIT/Apache-2.0/BSD dependencies only.

## Local test (no Docker required)

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python scripts/generate_samples.py             # regenerate 240 synthetic samples
pytest -q                                       # all tests green
python scripts/evaluate_redaction.py            # recall / false-positive report
python scripts/generate_openapi.py              # writes openapi.json
```

Tests use a temporary SQLite database and a temporary file KMS key ring, so they never touch production data or need external services.

## API surface (prefix `/api/v1`)

| Endpoint | Purpose |
|---|---|
| `POST /vault/tokenize` | `{type, value}` → `{token}`; AES-256-GCM ciphertext, no plaintext in DB |
| `POST /vault/detokenize` | `{token, reason}` → `{value}`; role-gated, reason mandatory, denials audited |
| `POST /redact` | Redact Chinese PII to `〔TYPE_n〕` tokens for tasks 1 and 3 |
| `GET /candidates` | City/station scoped list; cross-scope access → 403 |
| `GET /candidates/{id}/full` | Full PII view; requires a non-expired approval record |
| `POST /exports` | Export gate; requires approval + matching scope |
| `POST /consents`, `/rights-requests` | Consent version/time/channel and rights-request SLA tracking |
| `POST /consents/withdraw` | Immediate deletion of PII and chat originals |
| `POST /retention/run` | Fast-forwardable cleanup job (ISO `now` for reproducible tests) |
| `GET /audit/verify` | Verify hash chain via API |
| `POST /outbox/events` | HMAC-SHA256 signed contract events |
| `GET /health`, `/docs`, `/openapi.json` | Health, interactive docs, contract document |

Employee side: `Authorization: Bearer <HS256 JWT>` with claims `sub`, `role`, `city`, `station_id`. Candidate side uses a session token. Errors always use `{"code": "…", "message": "…"}`.

Example:

```bash
TOKEN=$(python -c "from app.auth import encode_jwt; print(encode_jwt({'sub':'r1','role':'recruiter'}))")
curl -s -X POST http://localhost:8000/api/v1/vault/tokenize \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"type":"phone","value":"13800138000"}'
```

## Design notes

- **Key separation**: data lives in PostgreSQL/SQLite; AES keys live in `keys/keys.json` (file KMS) or HashiCorp Vault KV-v2 (`VaultKMS`). Both implement the same `KMS` interface.
- **Rotation safety**: each vault row stores `key_version`. Rotating adds a new key version; older ciphertext keeps its version and remains decryptable.
- **Audit integrity**: each row stores `prev_hash` and `hash = SHA256(prev_hash + canonical(row))`. `python scripts/verify_chain.py --url <DB URL>` prints the first tampered row id and exits 1.
- **Anomaly alerting**: more than 20 view/export/detokenize actions by one actor in 5 minutes creates an `audit_alerts` row.
- **Retention**: rejected candidates 90 days (anonymize), chat transcripts 30 days (delete), minors 24 hours (anonymize); consent withdrawal is immediate. Every action writes a `deletion_ledger` row.
- **Redaction**: detects Chinese names with context, phones with spaces/hyphens, checksum-validated 18-digit IDs, Luhn-validated bank cards, and detailed addresses. Restoration requires an explicit token→value mapping from the controlled vault.

## Acceptance criteria → evidence

| AC | Evidence |
|---|---|
| 0 runnable repo | This repo + `docker-compose.yml` + `README.md` |
| 1 vault / rotation | `tests/test_vault.py` (direct table query, rotate-then-decrypt) |
| 2 ≥200 samples | `data/synthetic_samples.jsonl` (240), `tests/test_redact.py`, `scripts/evaluate_redaction.py` |
| 3 denial audit | `tests/test_audit.py::test_detokenize_denials_are_audited` |
| 4 tamper detection | `tests/test_audit.py::test_tampered_row_is_identified`, `scripts/verify_chain.py` |
| 5 retention / consent | `tests/test_retention.py` |
| 6 RBAC scope | `tests/test_rbac.py` (one cross-scope case per role) |
| 7 security self-test | `security/OWASP-Top10-selfcheck.md`, `security/penetration-self-test.md`, `security/dependency-scan.md` |
| 8 one command tests | `pytest -q`, recorded in `VERIFICATION.md` |

## License

MIT. Dependencies: FastAPI/Starlette/Pydantic/SQLAlchemy/cryptography (MIT or Apache-2.0/BSD), uvicorn/httpx/pg8000/pytest (BSD), pip-audit (Apache-2.0). No GPL/AGPL dependency.
