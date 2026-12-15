"""Build isolated signed test releases. Never serialize private signing keys."""

from hashlib import sha256

from app.crypto import generate_keypair, sign_message
from engine.models import Context, Identity, Node, Release


def sample(kind="standard", project="ledger", sequence=42, now=1800000000, submitter=None):
    pairs = {s: generate_keypair() for s in ("source", "compile", "package")}
    if kind == "shared_key":
        pairs["compile"] = pairs["source"]
    if kind == "self":
        submitter = pairs["source"][1]
    identities = {
        s: Identity(public_key=pair[1], scopes=[s + ":" + project], active=True)
        for s, pair in pairs.items()
    }

    def digest(label):
        return sha256(f"{project}/{sequence}/{label}".encode()).hexdigest()

    def node(label, stage, inputs, age):
        n = Node(
            digest=digest(label),
            stage=stage,
            materials=[digest(i) for i in inputs],
            built_at=now - age if age is not None else None,
            signer=stage,
        )
        sig = sign_message(pairs[stage][0], n.message(project, sequence))
        return n.model_copy(update={"signature": sig})

    source_age = {
        "boundary": 86400,
        "stale": 86401,
        "future": -1,
        "missing_clock": None,
        "inverted": 15,
    }.get(kind, 600)
    nodes = [node("src", "source", ["pkg"] if kind == "cycle" else [], source_age)]
    inputs = ["src"]
    if kind == "multisource":
        nodes.append(node("vendor", "source", [], 500))
        inputs.append("vendor")
    if kind == "missing":
        inputs.append("unavailable")
    if kind == "empty":
        inputs = []
    nodes.append(node("bin", "compile", inputs, 60))
    package = ["bin"]
    if kind in {"diamond", "fanout"}:
        for i in range(1, 16 if kind == "fanout" else 2):
            label = "bin" + str(i)
            package.append(label)
            nodes.append(node(label, "compile", ["src"], 40))
    if kind == "skip":
        package = ["src"]
    if kind == "duplicate_input":
        package.append("bin")
    nodes.append(node("pkg", "package", package, 0))
    if kind == "duplicate":
        nodes.append(nodes[0])
    if kind == "orphan":
        nodes.append(node("extra", "source", [], 400))
    if kind == "reordered":
        nodes.reverse()
    if kind == "unsigned":
        nodes[0] = nodes[0].model_copy(update={"signature": None})
    if kind == "tampered":
        nodes[1] = nodes[1].model_copy(update={"built_at": now - 30})
    if kind == "revoked":
        identities["compile"] = identities["compile"].model_copy(update={"active": False})
    if kind == "wrong_scope":
        identities["package"] = identities["package"].model_copy(
            update={"scopes": ["package:other"]}
        )
    if kind == "unknown":
        identities.pop("source")
    last = {"rollback": sequence + 1, "repeat": sequence, "history": None}.get(kind, sequence - 1)
    ctx = Context(
        now=now,
        last_sequence=last,
        identities=identities,
        submitter_key=submitter or generate_keypair()[1],
    )
    req = Release(project=project, sequence=sequence, artifact=digest("pkg"), nodes=nodes)
    return req, ctx
