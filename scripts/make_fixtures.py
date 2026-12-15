"""Regenerate benchmark with fresh synthetic keys from the repository root."""

from pathlib import Path

from engine.models import BenchmarkDataset, Case
from scripts.sample import sample


def main():
    cases = []
    for i, (kind, description, label) in enumerate(
        [
            ("standard", "Payment service hotfix", "allow"),
            ("diamond", "Two architecture builds sharing a reviewed source", "allow"),
            ("fanout", "Maximum package fan-in of sixteen binaries", "allow"),
            ("multisource", "Vendored source reviewed separately", "allow"),
            ("reordered", "Package listed before input statements", "allow"),
            ("boundary", "Source approval exactly one day old", "allow"),
            ("standard", "First release of a new project", "allow"),
            ("revoked", "Build service retired after signing", "block"),
            ("tampered", "Compilation timestamp changed in transit", "block"),
            ("unknown", "Source approver absent from registry", "block"),
            ("shared_key", "Two stage accounts alias one public key", "block"),
            ("missing", "Unresolved vendor input", "block"),
            ("orphan", "Unrelated evidence bundled in release", "block"),
            ("cycle", "Source depends on final package", "block"),
            ("duplicate", "Conflicting output identity", "block"),
            ("skip", "Uncompiled input sent to packaging", "block"),
            ("empty", "Compile job declares no sources", "block"),
            ("missing_clock", "Build timestamp not reported", "block"),
            ("stale", "Source approval expired one second ago", "block"),
            ("rollback", "Attempt to promote an older release", "block"),
        ],
        1,
    ):
        project = ["payments", "gateway", "ledger", "catalog"][i % 4]
        req, ctx = sample(kind, project, 1 if i == 7 else i + 80, 1797250000 + 900 * i)
        cases.append(
            Case(id=f"RW-{i:02}", description=description, request=req, context=ctx, label=label)
        )
    out = Path("fixtures/benchmark_data.json")
    out.parent.mkdir(exist_ok=True)
    out.write_text(BenchmarkDataset(cases=cases).model_dump_json(indent=2) + "\n", encoding="utf8")


if __name__ == "__main__":
    main()
