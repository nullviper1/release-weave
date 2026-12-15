import pytest

from engine.models import Release
from engine.policy import PolicyEngine
from engine.signatures import verify_signature
from scripts.sample import sample


@pytest.mark.parametrize(
    ("kind", "rule"),
    [
        ("wrong_scope", "R1"),
        ("self", "R1"),
        ("unsigned", "R1"),
        ("shared_key", "R1"),
        ("duplicate_input", "R2"),
        ("cycle", "R2"),
        ("orphan", "R2"),
        ("skip", "R3"),
        ("inverted", "R4"),
        ("future", "R4"),
        ("repeat", "R5"),
        ("history", "R5"),
    ],
)
def test_deny(kind, rule):
    req, ctx = sample(kind)
    result = PolicyEngine().evaluate(req, ctx)
    assert result.verdict == "deny"
    assert rule in [h.rule_id for h in result.rule_hits]
    assert result.risk_score == sum(h.weight for h in result.rule_hits)


def test_relabel_sequence():
    req, ctx = sample()
    changed = req.model_copy(update={"sequence": req.sequence + 1})
    assert PolicyEngine().evaluate(changed, ctx).verified_nodes == 0


def test_bad_signature_encoding():
    assert not verify_signature("invalid", b"test", "invalid")


def test_size_limit():
    req, _ = sample("fanout")
    data = req.model_dump()
    data["nodes"] *= 8
    with pytest.raises(ValueError):
        Release.model_validate(data)


def test_diamond():
    req, ctx = sample("diamond")
    result = PolicyEngine().evaluate(req, ctx)
    assert result.reachable_nodes == result.verified_nodes == 4
    assert result.risk_score == 0
