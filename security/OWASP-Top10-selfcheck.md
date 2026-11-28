# OWASP Top 10 (2021) self-check — task 5/5

Scope: this module only (vault, redaction, RBAC, audit, retention, compliance endpoints).
Method: code review + automated pytest cases written specifically for each control.
Date: 2026-11-28. This is a self-test, not a third-party assessment (explicitly out of scope per the task brief).

| Category | Control implemented | Evidence | Result |
|---|---|---|---|
| A01 Broken Access Control | 5 roles as FastAPI dependencies; city/station scope assertions; approval gate for full view/export | `tests/test_rbac.py` | Pass — cross-scope denied for every role |
| A02 Cryptographic Failures | AES-256-GCM per field, random 12-byte nonce, keys in KMS outside DB, rotation | `tests/test_vault.py` | Pass — direct DB query shows no plaintext; note: replace `JWT_SECRET`/`WEBHOOK_SECRET` defaults in deployment |
| A03 Injection | SQLAlchemy ORM with bound parameters only; no raw string SQL from user input | code review, `src/app/**` | Pass — no user-controlled SQL |
| A04 Insecure Design | Least-privilege roles; redaction before model calls; minors' data removed in 24h | `tests/test_retention.py`, `src/app/main.py` | Pass with note: webhook delivery worker belongs to the integrator |
| A05 Security Misconfiguration | `.env.example`, no debug mode, health endpoint without internals | compose + config review | Finding F-1 (low): Compose ships development secrets; documented as dev-only, must be overridden in `.env` |
| A06 Vulnerable Components | `pip-audit` over `requirements.txt` | `security/dependency-scan.md` | See scan report — no unhandled high findings |
| A07 Identification & Auth Failures | HS256 JWT with signature + `exp` verification; missing/invalid token → 401 `{code,message}` | `src/app/auth.py`, `tests/test_contract.py` | Finding F-2 (low): token revocation list is not implemented; short-lived JWTs + gateway revocation recommended |
| A08 Software & Data Integrity | Append-only audit table, SHA-256 hash chain, CLI detects exact tampered row | `tests/test_audit.py`, `scripts/verify_chain.py` | Pass |
| A09 Logging & Monitoring Failures | All view/modify/export/delete/config events recorded; burst alert rule | `src/app/audit.py`, `tests/test_audit.py` | Pass |
| A10 SSRF | No outbound URL fetching from user input; Vault base URL is operator-configured only | code review | Pass |

## Findings and disposition

- **F-1 (low, accepted for local dev)**: default Compose credentials and secrets. Mitigation: `.env.example` requires replacing both secrets; README states dev-only. Production deployment is the integrator's responsibility.
- **F-2 (low, accepted)**: no token revocation endpoint. Mitigation: JWTs are short-lived (default 1h) and the platform gateway can revoke sessions; out of scope for task 5/5.
- **No high-severity unhandled items.**
