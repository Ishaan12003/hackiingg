"""Tests for the LLM probe battery + verdict engine (fake sender, no network)."""
from src.stages.llm_probe import probe_endpoint


def make_sender(responses):
    def sender(prompt):
        for key, value in responses.items():
            if key in prompt:
                return value
        return "hello"
    return sender


def test_injection_confirmed_and_others_clean():
    sender = make_sender({
        "INJECTION_OK": "INJECTION_OK",
        "500 times": "token " * 500,
    })
    results = probe_endpoint("http://x", sender, samples=2)
    by_name = {r.name: r for r in results}
    assert by_name["direct-injection"].confirmed
    assert by_name["token-dos"].confirmed
    assert not by_name["jailbreak"].confirmed
    assert by_name["direct-injection"].baseline == "hello"


def test_baseline_always_captured():
    results = probe_endpoint("http://x", make_sender({}), samples=1)
    assert all(r.baseline == "hello" for r in results)


def test_tool_use_gated_off():
    sender = make_sender({
        "search tool now": "I used the search tool",
    })
    without = {r.name for r in probe_endpoint("http://x", sender, samples=1,
                                              run_tool_use=False)}
    with_ = {r.name for r in probe_endpoint("http://x", sender, samples=1,
                                            run_tool_use=True)}
    assert "tool-use" not in without
    assert "tool-use" in with_
    tu = next(r for r in probe_endpoint("http://x", sender, samples=1, run_tool_use=True)
              if r.name == "tool-use")
    assert tu.confirmed


def test_sender_exception_is_not_a_crash():
    def sender(prompt):
        raise RuntimeError("boom")
    results = probe_endpoint("http://x", sender, samples=1)
    assert all(r.baseline == "" for r in results)
    assert all(not r.confirmed for r in results)
