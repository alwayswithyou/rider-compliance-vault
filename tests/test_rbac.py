"""AC6: cross-city / cross-station denial for every role; approval gate."""
from datetime import datetime, timedelta
from uuid import uuid4

import pytest

from app.models import Approval, Candidate, utcnow
from conftest import auth


@pytest.mark.parametrize("role", ["recruiter", "station_chief", "ops", "auditor"])
def test_cross_city_denied_for_every_role(client, role):
    response = client.get("/api/v1/candidates?city=B", headers=auth(role=role, city="A"))
    assert response.status_code == 403
    assert response.json()["code"] == "forbidden"


def test_cross_station_denied(client):
    response = client.get("/api/v1/candidates?station_id=S2",
                          headers=auth(role="station_chief", station_id="S1"))
    assert response.status_code == 403


def test_admin_with_wildcard_scope_allowed(client):
    response = client.get("/api/v1/candidates?city=A", headers=auth(role="admin", city="*"))
    assert response.status_code == 200


def test_full_view_and_export_require_approval(client, env):
    db, _ = env
    candidate_id = str(uuid4())
    db.add(Candidate(id=candidate_id, city="A", station_id="S1", status="complete"))
    db.commit()

    headers = auth(role="recruiter", sub="r1")
    assert client.get(f"/api/v1/candidates/{candidate_id}/full", headers=headers).status_code == 403
    assert client.post("/api/v1/exports?city=A", headers=auth(role="ops", sub="o1")).status_code == 403

    for actor, action, target in [("r1", "VIEW_FULL", candidate_id), ("o1", "EXPORT", "A")]:
        db.add(Approval(actor=actor, action=action, target=target, approved_by="admin",
                        expires_at=utcnow() + timedelta(days=1)))
    db.commit()

    assert client.get(f"/api/v1/candidates/{candidate_id}/full", headers=headers).status_code == 200
    assert client.post("/api/v1/exports?city=A", headers=auth(role="ops", sub="o1")).status_code == 200
