# Penetration self-test — task 5/5

Date: 2026-11-28. Target: local FastAPI instance under the test harness.
Constraint: self-test only; third-party penetration testing is explicitly excluded by the task brief.

| # | Scenario | Method | Result |
|---|---|---|---|
| 1 | Unauthenticated vault access | `GET /api/v1/candidates` without header | 401 `{"code":"unauthorized"}` — denied |
| 2 | Forged JWT signature | Flip one character in JWT signature | 401 — denied |
| 3 | Expired JWT | Token with `exp` in the past | 401 — denied |
| 4 | Role escalation via token claim | `role=auditor` calling `/vault/detokenize` | 403 + `DETOKENIZE_DENIED` audit row — denied and recorded |
| 5 | Missing reason on detokenize | `reason=""` with an allowed role | 400 + audit row — denied and recorded |
| 6 | Cross-city IDOR | `city=B` with token scoped to `city=A` | 403 — denied |
| 7 | Cross-station IDOR | `station_id=S2` with token scoped to `S1` | 403 — denied |
| 8 | Full-record view without approval | `/candidates/{id}/full` with no approval record | 403 `approval_required` — denied |
| 9 | Export without approval | `/exports?city=A` with ops role, no approval | 403 — denied |
| 10 | Audit log tampering | `UPDATE audit_logs SET detail=...` then `verify_chain.py` | Tampered row id reported, exit code 1 — detected |
| 11 | SQL injection attempt in query params | `city=' OR 1=1--` | Bound parameter returns 200 with empty list, no data leak — denied |
| 12 | Plaintext search in DB | Direct `SELECT` of `vault_records` after tokenize | No plaintext column found — pass |
| 13 | Burst view/export | 3 sensitive actions by one actor in seconds with threshold=2 | `audit_alerts` row created — detected |
| 14 | Consent withdrawal residue | Withdraw, then query vault/chat tables | All related tokens and chats removed — pass |

Findings: no exploitable high-severity issue found in scope. Two low-severity configuration notes are recorded in `OWASP-Top10-selfcheck.md` (F-1, F-2). No real personal data was used; all samples are synthetic.
