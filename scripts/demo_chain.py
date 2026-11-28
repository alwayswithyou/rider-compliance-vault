"""Create a small demo DB with audit rows for the verify_chain CLI walkthrough."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
os.environ["DATABASE_URL"] = f"sqlite:///{((ROOT / 'data') / 'demo.db').as_posix()}"
os.environ["KMS_KEY_FILE"] = ((ROOT / "keys") / "demo-keys.json").as_posix()

from app.audit import append, verify_session  # noqa: E402
from app.db import SessionFactory, init_db  # noqa: E402

if __name__ == "__main__":
    init_db()
    db = SessionFactory()()
    append(db, "demo-recruiter", "VIEW_FULL", "candidate-demo-1", {"reason": "on-site verification"},
           role="recruiter")
    append(db, "demo-ops", "EXPORT", "city-A", {"rows": 12}, role="ops")
    append(db, "demo-auditor", "AUDIT_READ", "audit_logs", {}, role="auditor")
    print(verify_session(db))
    db.close()
