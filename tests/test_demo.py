from scripts.demo import demo


def test_demo():
    result = demo()
    assert result["first"]["decision"]["verdict"] == "allow"
    assert result["retry"]["decision"]["verdict"] == "deny"
    assert result["retry"]["sarif"]["runs"][0]["results"][0]["ruleId"] == "R5"
    assert result["audit"]["valid"]
