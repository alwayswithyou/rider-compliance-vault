# Verification record — task 5/5

All commands below were actually executed on 2026-11-28 in `D:\clawhunt\rider-compliance-vault`.
Environment: Windows, Python 3.13.14 locally (project targets Python 3.12; the Docker image uses 3.12), FastAPI 0.165.0, SQLAlchemy 2.1.9, cryptography 50.0.2, pytest 9.2.0.

## 1. Generate synthetic samples

```bash
PYTHONPATH=src python scripts/generate_samples.py
```
Expected: 240 synthetic records written to `data/synthetic_samples.jsonl`.
Actual:
```
wrote 240 synthetic samples -> D:\clawhunt\rider-compliance-vault\data\synthetic_samples.jsonl
```

## 2. Redaction recall / false positives (AC2)

```bash
PYTHONPATH=src python scripts/evaluate_redaction.py
```
Actual (excerpt):
```
{
  "samples": 240,
  "recall_by_type": {
    "NAME": 1.0,
    "PHONE": 1.0,
    "ID": 1.0,
    "ADDRESS": 1.0,
    "BANK": 1.0
  },
  "false_positives": 0,
  "detected_spans": 660,
  "false_positive_rate": 0.0
}
```
Expected: phone and ID recall 100%; name and address ≥95%. Result: all 100%, false-positive rate 0.0 on the shipped sample set. Sample inputs included spaced/hyphenated phone numbers, spaced ID numbers, mixed-address forms and foreign personal names.

## 3. One-command test suite (AC1, AC3–AC6, AC8)

```bash
pytest -q
```
Expected: all tests pass.
Actual:
```
...........................                                              [100%]
27 passed, 1 warning in 5.34s
```
The single remaining warning is upstream: Starlette 1.10's TestClient deprecates the bundled `httpx` adapter. It does not affect results. The project target runtime is Python 3.12.

Test-to-criterion map:
- `tests/test_vault.py` — AC1: round trip, direct table query shows no plaintext, rotation keeps old ciphertext decryptable.
- `tests/test_audit.py` — AC3 (both denial types audited), AC4 (tampered row pinpointed), anomaly alert.
- `tests/test_retention.py` — AC5: 90d / 30d / 24h fast-forward cleanup and immediate consent withdrawal.
- `tests/test_rbac.py` — AC6: four non-admin roles denied cross-city, plus cross-station and approval gate.
- `tests/test_contract.py`, `tests/test_api.py` — contract v1 error body, OpenAPI paths, HMAC outbox, HTTP flows.

## 4. OpenAPI document (contract v1)

```bash
python scripts/generate_openapi.py
```
Actual: `wrote D:\clawhunt\rider-compliance-vault\openapi.json` (23,908 bytes). `tests/test_contract.py` asserts the required paths are present.

## 5. Tamper-evident audit CLI (AC4)

```bash
python scripts/demo_chain.py                       # creates data/demo.db with 3 audit rows
python scripts/verify_chain.py --url sqlite:///D:/clawhunt/rider-compliance-vault/data/demo.db
python scripts/tamper_demo.py                      # changes audit row 2
python scripts/verify_chain.py --url sqlite:///D:/clawhunt/rider-compliance-vault/data/demo.db
```
Expected: clean chain passes; after tampering the tool identifies row 2 and exits 1.
Actual (clean):
```
{
  "ok": true,
  "rows": 3,
  "issues": [],
  "first_tampered_id": null
}
```
exit code 0.
Actual (after tampering):
```
TAMPERING DETECTED: first affected audit row id=2
{
  "ok": false,
  "rows": 3,
  "issues": [
    {"id": 2, "kind": "hash_mismatch", "action": "EXPORT", "actor": "demo-ops",
     "detail": "row content does not match stored hash"}
  ],
  "first_tampered_id": 2
}
```
exit code 1. Note: `data/demo.db` is intentionally left tampered as evidence; delete it to start clean.

## 6. Dependency scan (AC7)

```bash
pip-audit -r requirements.txt --timeout 20 --progress-spinner off
```
Expected: no known vulnerabilities in declared dependencies.
Actual (final line):
```
No known vulnerabilities found
```
exit code 0. Full verbose audit log was collected during the run; the scan covered all direct and transitive packages in `requirements.txt`. See also `security/dependency-scan.md`.

---
All data used above is synthetic. No real personal information was processed and no data was sent to any external model.
