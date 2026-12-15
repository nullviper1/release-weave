"""Verify the complete declared build graph before a release advances."""

from graphlib import CycleError, TopologicalSorter

from engine.models import Context, Decision, Release, RuleHit
from engine.signatures import raw_key, verify_signature

RULES = {
    "R1": ("Signer trust", 30),
    "R2": ("Graph closure", 25),
    "R3": ("Build stages", 20),
    "R4": ("Evidence clock", 15),
    "R5": ("Release sequence", 10),
}


class PolicyEngine:
    version = "1.0"

    def evaluate(self, request: Release, ctx: Context) -> Decision:
        errors = {code: set() for code in RULES}
        nodes = {n.digest: n for n in request.nodes}
        if len(nodes) != len(request.nodes):
            errors["R2"].add("duplicate output digest")
        root = nodes.get(request.artifact)
        if root is None or root.stage != "package":
            errors["R3"].add("target must be a package")
        graph = {d: n.materials for d, n in nodes.items()}
        try:
            TopologicalSorter(graph).prepare()
        except CycleError:
            errors["R2"].add("cyclic dependency")

        pending = [request.artifact]
        seen = set()
        while pending:
            digest = pending.pop()
            if digest in seen:
                continue
            if digest not in nodes:
                errors["R2"].add("unresolved material " + digest[:12])
                continue
            seen.add(digest)
            pending.extend(graph[digest])
        if seen != set(nodes):
            errors["R2"].add("unreachable evidence")

        verified = 0
        stages = {}
        for node in request.nodes:
            prefix = node.digest[:12]
            signer = ctx.identities.get(node.signer)
            scope = f"{node.stage}:{request.project}"
            key = raw_key(signer.public_key) if signer else None
            if (
                not signer
                or not key
                or not signer.active
                or scope not in signer.scopes
                or not raw_key(ctx.submitter_key)
                or key == raw_key(ctx.submitter_key)
            ):
                errors["R1"].add(f"{prefix} signer unavailable or unauthorized")
            elif not verify_signature(
                signer.public_key,
                node.message(request.project, request.sequence),
                node.signature or "",
            ):
                errors["R1"].add(f"{prefix} invalid or absent signature")
            else:
                verified += 1
                if stages.setdefault(key, node.stage) != node.stage:
                    errors["R1"].add("one signing key spans multiple stages")

            if node.built_at is None or not 0 <= ctx.now - node.built_at <= 86400:
                errors["R4"].add(f"{prefix} timestamp missing or outside 24h window")
            if len(set(node.materials)) != len(node.materials):
                errors["R2"].add(f"{prefix} duplicate input")
            if (node.stage == "source") != (not node.materials):
                errors["R3"].add(f"{prefix} only approved sources may be leaves")
            for material in node.materials:
                parent = nodes.get(material)
                if not parent:
                    continue
                if parent.stage != {"compile": "source", "package": "compile"}.get(node.stage):
                    errors["R3"].add(f"{prefix} unexpected input stage")
                if (
                    parent.built_at is not None
                    and node.built_at is not None
                    and parent.built_at > node.built_at
                ):
                    errors["R4"].add(f"{prefix} built before its input")
        if ctx.last_sequence is None or request.sequence <= ctx.last_sequence:
            errors["R5"].add("unknown release history or non-increasing sequence")
        hits = [
            RuleHit(rule_id=k, title=RULES[k][0], weight=RULES[k][1], reason="; ".join(sorted(v)))
            for k, v in errors.items()
            if v
        ]
        return Decision(
            verdict="deny" if hits else "allow",
            risk_score=sum(h.weight for h in hits),
            rule_hits=hits,
            policy_version=self.version,
            artifact=request.artifact,
            verified_nodes=verified,
            reachable_nodes=len(seen),
        )
