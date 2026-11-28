# Dependency scan

Tool: `pip-audit` over `requirements.txt` (Apache-2.0 licensed).
Command and raw output are recorded in `VERIFICATION.md`.

## Policy

Allowed licenses: MIT / Apache-2.0 / BSD / PostgreSQL. GPL and AGPL dependencies are prohibited.
Declared dependencies and their licenses:

| Package | License | Use |
|---|---|---|
| fastapi | MIT | HTTP API |
| uvicorn | BSD | ASGI server |
| SQLAlchemy | MIT | ORM |
| pg8000 | BSD | PostgreSQL driver |
| cryptography | Apache-2.0 / BSD | AES-256-GCM |
| pydantic | MIT | request validation |
| httpx | BSD | TestClient |
| pytest | MIT | tests |
| pip-audit | Apache-2.0 | scan tool (dev only) |

## Result

Command executed 2026-11-28:
```
pip-audit -r requirements.txt --timeout 20 --progress-spinner off
```
Result:
```
No known vulnerabilities found
```
Exit code 0. All direct and transitive dependencies declared in `requirements.txt` were scanned. No GPL/AGPL dependency is declared. No advisory required disposition; no high-severity item is left unhandled.
