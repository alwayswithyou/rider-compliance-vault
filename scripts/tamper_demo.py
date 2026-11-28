"""Deliberately tamper one audit row to demonstrate the detector."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
os.environ["DATABASE_URL"] = f"sqlite:///{((ROOT / 'data') / 'demo.db').as_posix()}"

from app.db import SessionFactory  # noqa: E402
from sqlalchemy import text  # noqa: E402

if __name__ == "__main__":
    db = SessionFactory()()
    db.execute(text("UPDATE audit_logs SET detail=:d WHERE id=2"), {"d": '{"rows":9999}'})
    db.commit()
    db.close()
    print("tampered audit row 2")
