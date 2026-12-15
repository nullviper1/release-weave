import json
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

NonceStatus = Literal["fresh", "expired", "unknown", "replayed", "unchecked"]
TokenStatus = Literal["valid", "invalid", "expired", "revoked"]


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Project = Annotated[str, Field(pattern=r"^[a-z]{3,32}$")]
Stage = Literal["source", "compile", "package"]


class Node(Strict):
    digest: Digest
    materials: list[Digest] = Field(max_length=16)
    stage: Stage
    signer: str = Field(pattern=r"^[a-zA-Z0-9_.-]{3,64}$")
    built_at: int | None = Field(None, ge=0)
    signature: str | None = Field(None, max_length=100)

    def message(self, project: str, sequence: int) -> bytes:
        payload = {
            "project": project,
            "sequence": sequence,
            "node": self.model_dump(exclude={"signature"}),
        }
        return b"release-weave/node/v1\n" + canonical_json(payload)


class Release(Strict):
    project: Project
    sequence: int = Field(ge=1, le=2**63 - 1)
    artifact: Digest
    nodes: list[Node] = Field(min_length=1, max_length=128)


class Identity(Strict):
    public_key: str
    scopes: list[str]
    active: bool


class Context(Strict):
    now: int = Field(ge=0)
    last_sequence: int | None = Field(None, ge=0)
    identities: dict[str, Identity]
    submitter_key: str


class RuleHit(Strict):
    rule_id: str
    title: str
    weight: int
    reason: str


class Decision(Strict):
    verdict: Literal["allow", "deny"]
    risk_score: int = Field(ge=0, le=100)
    rule_hits: list[RuleHit]
    policy_version: str
    artifact: Digest
    verified_nodes: int
    reachable_nodes: int


class Case(Strict):
    id: str
    description: str
    request: Release
    context: Context
    label: Literal["allow", "block"]


class BenchmarkDataset(Strict):
    cases: list[Case] = Field(min_length=20, max_length=20)
