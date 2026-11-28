"""Runtime configuration. All secrets come from environment variables.

No real personal data is shipped with this repository: every sample under
``data/`` is synthetically generated.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


@dataclass
class Settings:
    database_url: str = field(
        default_factory=lambda: os.getenv("DATABASE_URL")
        or f"sqlite:///{((ROOT / 'data') / 'app.db').as_posix()}"
    )
    redis_url: str = field(default_factory=lambda: os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"))
    jwt_secret: str = field(default_factory=lambda: os.getenv("JWT_SECRET", "dev-only-change-me"))
    kms_key_file: str = field(
        default_factory=lambda: os.getenv("KMS_KEY_FILE", ((ROOT / "keys") / "keys.json").as_posix())
    )
    vault_addr: str = field(default_factory=lambda: os.getenv("VAULT_ADDR", ""))
    vault_token: str = field(default_factory=lambda: os.getenv("VAULT_TOKEN", ""))
    webhook_secret: str = field(default_factory=lambda: os.getenv("WEBHOOK_SECRET", "dev-webhook-secret"))

    # Retention policy (days unless noted). Audit logs are kept >= 6 months.
    rejected_candidate_days: int = 90
    chat_transcript_days: int = 30
    minor_hours: int = 24
    audit_retention_months: int = 6
    # Anomaly rule: more than N view/export actions by one actor in M minutes.
    anomaly_view_threshold: int = 20
    anomaly_window_minutes: int = 5


settings = Settings()
