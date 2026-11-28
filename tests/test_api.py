"""End-to-end smoke: health, vault endpoints via HTTP, redaction, audit verify."""
from conftest import auth


def test_health(client):
    assert client.get("/health").json()["status"] == "ok"


def test_vault_http_flow_and_audit(client):
    token = client.post("/api/v1/vault/tokenize", headers=auth(role="recruiter"),
                        json={"type": "phone", "value": "13800138000"}).json()["token"]
    assert token.startswith("vlt:phone:")

    revealed = client.post("/api/v1/vault/detokenize", headers=auth(role="recruiter"),
                           json={"token": token, "reason": "phone verification"})
    assert revealed.status_code == 200
    assert revealed.json()["value"] == "13800138000"

    denied = client.post("/api/v1/vault/detokenize", headers=auth(role="auditor"),
                         json={"token": token, "reason": "just curious"})
    assert denied.status_code == 403
    assert denied.json()["code"] == "forbidden"

    verified = client.get("/api/v1/audit/verify", headers=auth(role="auditor"))
    assert verified.status_code == 200
    assert verified.json()["ok"] is True
    assert verified.json()["rows"] >= 3


def test_redact_endpoint(client):
    response = client.post("/api/v1/redact", headers=auth(role="ops"),
                           json={"text": "姓名：李建国，手机：13800138000"})
    assert response.status_code == 200
    assert response.json()["redacted"] == "姓名：〔NAME_1〕，手机：〔PHONE_1〕"
