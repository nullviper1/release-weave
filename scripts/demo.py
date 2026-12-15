"""Run a complete disposable signing and promotion flow without a network listener."""

import json
import time

from fastapi.testclient import TestClient

from app.client import SignedAgent
from app.config import Settings
from app.crypto import generate_keypair, new_secret
from app.main import create_app
from scripts.sample import sample


def demo():
    key = new_secret()
    admin = {"Authorization": "Bearer " + key}
    private, public = generate_keypair()
    example, ctx = sample("diamond", now=int(time.time()), submitter=public)
    with TestClient(create_app(Settings(db_path=":memory:", bootstrap_admin_key=key))) as client:

        def register(name, public_key, scopes):
            client.post(
                "/admin/agents",
                headers=admin,
                json={"agent_id": name, "public_key": public_key, "allowed_scopes": scopes},
            ).raise_for_status()

        for name, identity in ctx.identities.items():
            register(name, identity.public_key, identity.scopes)
        register("publisher", public, ["promote:ledger"])
        agent = SignedAgent(client, "publisher", private)
        agent.open_session()
        agent.request_capability(["promote:ledger"]).raise_for_status()
        accepted = agent.promote(example.model_dump())
        accepted.raise_for_status()
        retried = agent.promote(example.model_dump())
        return {
            "first": accepted.json(),
            "retry": retried.json(),
            "audit": client.get("/admin/audit/verify", headers=admin).json(),
        }


if __name__ == "__main__":
    print(json.dumps(demo(), indent=2))
