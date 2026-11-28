"""Shared contract v1 checks: paths, error body, HMAC outbox, OpenAPI document."""
import hashlib
import hmac
import json

from app.config import settings
from app.outbox import EVENT_TYPES, sign
from conftest import auth


def test_openapi_covers_contract_paths(client):
    doc = client.get("/openapi.json").json()
    paths = doc["paths"]
    for path in [
        "/api/v1/vault/tokenize", "/api/v1/vault/detokenize",
        "/api/v1/consents", "/api/v1/rights-requests/{request_id}",
        "/api/v1/candidates", "/api/v1/audit/verify",
    ]:
        assert path in paths


def test_error_body_shape(client):
    response = client.get("/api/v1/candidates")
    assert response.status_code == 401
    assert set(response.json().keys()) == {"code", "message"}


def test_outbox_signature(client, env):
    payload = {"candidate_id": "c-1", "status": "complete"}
    expected = hmac.new(settings.webhook_secret.encode(),
                        json.dumps(payload, sort_keys=True, ensure_ascii=False,
                                   separators=(",", ":")).encode(),
                        hashlib.sha256).hexdigest()
    assert sign(payload) == expected

    response = client.post("/api/v1/outbox/events", headers=auth(role="ops"),
                           json={"event_type": "candidate.created", "payload": payload})
    assert response.status_code == 200
    assert response.json()["signature"] == expected
    assert "candidate.created" in EVENT_TYPES
