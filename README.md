# Release Weave

A signed package is only the last step in a build. Release Weave checks every declared dependency back to approved source digests before recording a promotion. A single revoked intermediate signer blocks the release, even if the final package signature is valid.

## Retired signer

The build service lost signing authority after the build. The verifier checks trust again at promotion time.

```text
RW-08 Build service retired after signing
verdict deny risk 30
R1 191ce80061d2 signer unavailable or unauthorized
```

<details>
<summary>Reproduce this example</summary>

Run from the repository root with the development dependencies installed. This example uses synthetic data.

```bash
python - <<'PY'
from pathlib import Path
from engine.models import BenchmarkDataset
from engine.policy import PolicyEngine
cases = BenchmarkDataset.model_validate_json(Path('fixtures/benchmark_data.json').read_bytes()).cases
case = cases[7]
print(case.id, case.description)
decision = PolicyEngine().evaluate(case.request, case.context)
print('verdict', decision.verdict, 'risk', decision.risk_score)
for hit in decision.rule_hits:
    print(hit.rule_id, hit.reason)
PY
```

</details>

[Docker's software supply chain report](https://www.docker.com/resources/software-supply-chain-security-report/) motivates verifying evidence in the delivery pipeline. [YC's RFS](https://www.ycombinator.com/rfs) highlights local deployment needs. The verifier works without contacting builders or a cloud registry.

**Try it locally** after installing the development requirements with `python -m scripts.demo`. It creates disposable keys and an in-memory database, signs a four-node graph, promotes it once and shows the R5 refusal on retry.

## Architecture

```mermaid
flowchart LR
  A[Trusted client] -->|Ed25519 signed JSON| G[FastAPI]
  O[Operator] -->|Role key| G
  G -->|Consume nonce and resolve grant| S[(SQLite WAL)]
  G --> P[Deterministic policy]
  P --> D[Decision and reasons]
  D -->|Audit| S
  D --> A
  B[Offline fixtures] --> P
  B --> R[JSON and SARIF]
```

```mermaid
stateDiagram-v2
    [*] --> Registered
    Registered --> Session: fresh signed request
    Session --> Grant: scope subset
    Grant --> Decision: fresh signed request
    Grant --> Expired: TTL reached
    Grant --> Revoked: session or agent revoked
    Decision --> Grant: grant still live
    Expired --> [*]
    Revoked --> [*]
```

## Quickstart

Use Python 3.12 in a fresh virtual environment. Run from the repository root.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
python scripts/evaluate.py
export SENTINEL_BOOTSTRAP_ADMIN_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn app.main:build_default_app --factory --no-access-log
```

PowerShell users can activate with `.venv\Scripts\Activate.ps1` and set the key with
`$env:SENTINEL_BOOTSTRAP_ADMIN_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"`.
Alternatively run `docker compose up --build` after setting the key. Keep it stable in a secret manager across restarts. Changing it replaces the bootstrap credential. Use a separate database and signing keys per deployment.

Check `GET /healthz` and browse [local API docs](http://127.0.0.1:8000/docs). See [the integration tests](tests/test_gateway.py) for a runnable signed client and [the SQLite DDL](app/store.py) for storage contracts.

## Integration

1. An admin sends a bearer key to `POST /admin/agents` with agent_id, public_key (base64 raw Ed25519) and allowed_scopes. Use `POST /admin/principals` to mint a read-only auditor key.
2. For each signed POST, get a new nonce from `POST /v1/nonces` with agent_id. Set X-Agent-Id, X-Nonce and X-Signature (base64). Sign the exact serialized bytes using [canonical_message](app/crypto.py). This binds the service context, verb, path, agent, nonce, body hash and optional bearer hash.
3. POST an empty JSON object to `/v1/sessions`, then session_id and scopes to `/v1/capabilities`. Both calls require signatures. Use the returned token as bearer on each decision. Default nonce lifetime is 60 seconds. Grants last 30 seconds.
4. POST session_id and release to `/v1/promotions` with scope `promote:ledger` for project ledger. Require HTTP 200 with decision.verdict equal to allow. Read audit_seq, decision and sarif. A 403 may indicate an insufficient grant or a policy denial. Fail closed on any other response or timeout. This service records an authorization and never uploads an artifact.
5. POST `/admin/agents/{agent_id}/revoke` or `/admin/sessions/{session_id}/revoke` to invalidate grants. Inspect `GET /admin/audit` and `GET /admin/audit/verify` with an auditor or admin key.

## Policy

| Control | Weight | Failure condition |
| --- | ---: | --- |
| R1 Signer trust | 30 | Missing or invalid signature, unknown or inactive key, wrong project scope, publisher key reuse or one key used across stages |
| R2 Graph closure | 25 | Missing, duplicate, disconnected or cyclic evidence |
| R3 Build stages | 20 | Declared target is not a package, stage skipped or non-source leaf |
| R4 Evidence clock | 15 | Timestamp missing, in the future, older than 24 hours or earlier than an input |
| R5 Release sequence | 10 | Missing history or sequence no higher than the last accepted promotion |

Each failed control contributes once. Zero permits promotion. Any hit blocks, regardless of weight. Invalid structural data returns HTTP 422. The SQLite write transaction checks current grants, signer status and the highest accepted project sequence before committing a promotion and its audit entry. Reuse of a sequence fails even with a fresh request nonce.

### Signed evidence contract

The [strict Pydantic models](engine/models.py) define a release as project, sequence, artifact and nodes. Identify the intended artifact by its lowercase SHA-256 digest. Pass up to 128 nodes in any order, each with at most 16 material digests. A source statement has no inputs. Each compile statement names one or more source digests. A package names one or more compile digests. Separate compile statements can share the same source.

```mermaid
flowchart LR
    Source[Reviewed source] --> A[Linux amd64]
    Source --> B[Linux arm64]
    A --> P[Release package]
    B --> P
```

Each builder signs the bytes returned by `Node.message(project, sequence)` with Ed25519. This binds a versioned domain prefix, project, sequence, signer ID, output digest, stage, ordered material digests and Unix timestamp. Encode the signature as standard base64. Use distinct operator-controlled keys for each stage and for the promoter. For the ledger example register source:ledger, compile:ledger, package:ledger and promote:ledger separately. A project name is 3–32 lowercase letters. A sequence is a positive signed 64-bit integer.

See [signed sample construction](scripts/sample.py) and the [end-to-end client](scripts/demo.py). The benchmark includes disposable public identities and a synthetic clock. The live API builds that context from SQLite and server time. Recreate the corpus with `python -m scripts.make_fixtures` to generate fresh signatures. Private keys stay in memory.

## Threat model and deployment limits

| Risk | Control | Residual responsibility |
| --- | --- | --- |
| Replay or modification | Signature verification before atomic nonce consumption | Terminate TLS and protect client signing keys |
| Grant misuse | Live database checks on decisions | Isolate admin endpoints and limit nonce requests at ingress |
| Audit edits | SHA-256 chain over event details | Anchor the head externally to detect truncation or complete rewrites |
| Incomplete dependency declaration | Check closure of the supplied graph | Trust instrumented builders to include every material. The service cannot discover omitted inputs |
| Wrong artifact dispatched | Return and audit the approved digest | Verify the actual bytes at deployment and promote only that digest |
| Colluding or compromised signing systems | Require stage separation by key | Establish independent ownership and rotate signing keys |
| Recovery from a stale backup | Strict sequence per project | Reconcile the last approved sequence against an external ledger before resuming |

Run a single instance on local persistent storage. Restrict file access, cap request size, protect docs, enforce rate limits, plan retention and exercise restore before deployment. A lost SQLite volume loses grants and audit continuity. This build has local functional tests only. Load, disaster recovery, container runtime and independent security review remain release gates.

## Measured regression benchmark

Windows, CPython 3.12.16. 31 tests passed. Positive means block. The runner scores 20 distinct synthetic cases once and times 100 passes over the already parsed inputs after warmup. Nearest-rank p95 is in microseconds and excludes signing, database, HTTP, parsing and report I/O. Repeated timings add no labels. These results establish regression behavior on a small curated corpus only.

```json
{
  "cases": 20,
  "tp": 13,
  "fp": 0,
  "tn": 7,
  "fn": 0,
  "precision": 1.0,
  "recall": 1.0,
  "f1": 1.0,
  "samples": 2000,
  "p95_us": 2241.8
}
```

The runner writes metrics.json, decisions.json and benchmark.sarif under reports/. A fixture mismatch returns a nonzero exit code. Expected fixture blocks are successful regressions. CI also runs Ruff, Bandit, pytest and a container build on pushes and pull requests.
