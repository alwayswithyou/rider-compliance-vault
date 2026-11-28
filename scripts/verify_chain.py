"""CLI: verify the append-only audit hash chain.

    python scripts/verify_chain.py --url sqlite:////abs/path/app.db
    DATABASE_URL=... python scripts/verify_chain.py

Exit code 0 = chain intact; 1 = tampering detected.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from app.audit import verify_session  # noqa: E402
from app.config import settings  # noqa: E402
from app.db import SessionFactory  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify audit log hash chain")
    parser.add_argument("--url", default=None, help="SQLAlchemy database URL (defaults to DATABASE_URL)")
    args = parser.parse_args()

    session = SessionFactory(args.url or settings.database_url)()
    try:
        report = verify_session(session)
    finally:
        session.close()
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if not report["ok"]:
        print(f"TAMPERING DETECTED: first affected audit row id={report['first_tampered_id']}", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
