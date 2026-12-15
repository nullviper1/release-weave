import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.crypto import canonical_message, generate_keypair, new_secret, sign_message
from app.main import create_app
from app.store import Store
from engine.report import sarif
from scripts.evaluate import run

SCOPES = ["promote:ledger"]


@pytest.fixture
def gateway(tmp_path):
    key = new_secret()
    now = [1000.0]
    app = create_app(
        Settings(db_path=str(tmp_path / "audit.db"), bootstrap_admin_key=key), clock=lambda: now[0]
    )
    private, public = generate_keypair()
    admin = {"Authorization": "Bearer " + key}
    with TestClient(app) as client:
        assert (
            client.post(
                "/admin/agents",
                json={"agent_id": "bot", "public_key": public, "allowed_scopes": SCOPES},
                headers=admin,
            ).status_code
            == 201
        )

        def signed(path, data, token=None):
            nonce = client.post("/v1/nonces", json={"agent_id": "bot"}).json()["nonce"]
            body = json.dumps(data).encode()
            msg = canonical_message(
                method="POST", path=path, agent_id="bot", nonce=nonce, body=body, bearer_token=token
            )
            headers = {
                "X-Agent-Id": "bot",
                "X-Nonce": nonce,
                "X-Signature": sign_message(private, msg),
                "Content-Type": "application/json",
            }
            if token:
                headers["Authorization"] = "Bearer " + token
            return lambda: client.post(path, content=body, headers=headers)

        yield client, signed, admin, now


def grant(signed):
    sid = signed("/v1/sessions", {})().json()["session_id"]
    token = signed("/v1/capabilities", {"session_id": sid, "scopes": SCOPES})().json()["token"]
    return sid, token


def test_replay(gateway):
    call = gateway[1]("/v1/sessions", {})
    assert call().status_code == 201
    assert call().status_code == 401


def test_nonce_deadline(gateway):
    call = gateway[1]("/v1/sessions", {})
    gateway[3][0] += 60
    assert call().status_code == 401


def test_no_escalation(gateway):
    signed = gateway[1]
    sid, _ = grant(signed)
    assert (
        signed("/v1/capabilities", {"session_id": sid, "scopes": ["billing:admin"]})().status_code
        == 403
    )


def test_auditor(gateway):
    client, _, admin, _ = gateway
    key = client.post(
        "/admin/principals", headers=admin, json={"name": "ops", "role": "auditor"}
    ).json()["api_key"]
    headers = {"Authorization": "Bearer " + key}
    assert client.post("/admin/agents/bot/revoke", headers=headers).status_code == 403
    assert client.get("/admin/audit/verify", headers=headers).json()["valid"]
    assert client.get("/admin/audit").status_code == 401


def test_persistence_and_race(tmp_path):
    path = str(tmp_path / "race.db")
    db = Store(path)
    other = Store(path)
    nonce, _ = db.issue_nonce("bot", 1, 60, 1)
    assert other.issue_nonce("bot", 1, 60, 1) is None
    with ThreadPoolExecutor(2) as pool:
        outcomes = list(pool.map(lambda s: s.consume_nonce("bot", nonce, 2), [db, other]))
    assert sorted(outcomes) == ["fresh", "replayed"]
    db.audit(actor="bot", action="test", outcome="ok", detail={}, now=2.0)
    db.close()
    assert other.verify_audit_chain().entries_checked == 1
    other.close()


def test_benchmark():
    metrics, results = run()
    assert metrics["cases"] == len(dict(results)) == 20
    assert metrics["precision"] == metrics["recall"] == metrics["f1"] == 1
    assert metrics["p95_us"] > 0
    assert all(0 <= d.risk_score <= 100 for _, d in results)
    assert {r["ruleId"] for r in sarif("suite", results)["runs"][0]["results"]} >= {
        "R1",
        "R2",
        "R3",
        "R4",
        "R5",
    }


@pytest.mark.parametrize("condition", ["valid", "expired", "session", "agent", "wrong_token"])
def test_access(gateway, condition):
    client, signed, admin, clock = gateway
    sid, token = grant(signed)
    request = invoke(client, signed, sid, new_secret() if condition == "wrong_token" else token)
    if condition == "expired":
        clock[0] += 30
    if condition == "session":
        assert client.post(f"/admin/sessions/{sid}/revoke", headers=admin).json()["revoked"]
    if condition == "agent":
        assert client.post("/admin/agents/bot/revoke", headers=admin).json()["revoked"]
    response = request()
    if condition == "valid":
        assert response.status_code == 200, response.text
        assert request().status_code == 401
    else:
        assert response.status_code in (401, 403)
    assert token not in client.get("/admin/audit", headers=admin).text


def setup_release(client):
    from scripts.sample import sample

    release, ctx = sample(now=1000)
    store = client.app.state.sentinel.store
    for name, identity in ctx.identities.items():
        store.register_agent(name, identity.public_key, identity.scopes, 1000)
    return release.model_dump()


def invoke(client, signed, sid, token):
    return signed("/v1/promotions", {"session_id": sid, "release": setup_release(client)}, token)


def test_revoked_intermediate(gateway):
    client, signed, admin, _ = gateway
    sid, token = grant(signed)
    call = invoke(client, signed, sid, token)
    assert client.post("/admin/agents/compile/revoke", headers=admin).json()["revoked"]
    result = call()
    assert result.status_code == 403
    assert result.json()["sarif"]["runs"][0]["results"][0]["ruleId"] == "R1"


def test_duplicate_promotion(gateway):
    client, signed, _, _ = gateway
    sid, token = grant(signed)
    body = {"session_id": sid, "release": setup_release(client)}
    calls = [signed("/v1/promotions", body, token) for _ in range(4)]
    with ThreadPoolExecutor(4) as pool:
        replies = list(pool.map(lambda fn: fn(), calls))
    assert sorted(r.status_code for r in replies) == [200, 403, 403, 403]
    for r in replies:
        if r.status_code == 403:
            assert r.json()["decision"]["rule_hits"][0]["rule_id"] == "R5"


def test_client_cannot_set_history(gateway):
    client, signed, _, _ = gateway
    sid, token = grant(signed)
    body = {"session_id": sid, "release": setup_release(client), "last_sequence": 0}
    assert signed("/v1/promotions", body, token)().status_code == 422
