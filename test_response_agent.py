"""
Tests for response_agent.py. No API key needed: the Claude client is faked.
Run:  python -m pytest -v
"""

import json
from types import SimpleNamespace

import pytest

import response_agent as ra

SAMPLE = {
    "source_ip": "10.0.0.1",
    "destination_ip": "10.0.0.2",
    "alert_type": "Port Scan",
    "severity": "medium",
}


@pytest.fixture(autouse=True)
def isolated_logs(tmp_path, monkeypatch):
    """Each test writes to its own empty log directory."""
    monkeypatch.setattr(ra, "LOG_DIR", tmp_path)
    monkeypatch.setattr(ra, "DECISION_LOG", tmp_path / "response_decisions.jsonl")
    monkeypatch.setattr(ra, "BLOCKLIST_FILE", tmp_path / "simulated_blocklist.json")
    monkeypatch.setattr(ra, "PROTECTED_IPS", {"10.0.0.254"})


# ---------- fake Claude client ------------------------------------------------


def tool_use(name, inp, id_="t1"):
    return SimpleNamespace(type="tool_use", name=name, input=inp, id=id_)


class FakeClient:
    """Plays back scripted responses; records what it was sent."""

    def __init__(self, scripted):
        self.scripted = list(scripted)
        self.calls = []
        self.messages = self

    def create(self, **kwargs):
        self.calls.append(json.loads(json.dumps(kwargs["messages"], default=str)))
        content = self.scripted.pop(0)
        return SimpleNamespace(content=content, stop_reason="tool_use")


def decision(action="increase_monitoring", risk="Medium"):
    return {
        "classification": "Suspicious reconnaissance",
        "risk_level": risk,
        "recommended_action": action,
        "reason": "Multiple ports were probed on the target.",
        "confidence": 0.8,
    }


# ---------- alert validation --------------------------------------------------


def test_rejects_missing_fields():
    with pytest.raises(ra.AlertError):
        ra.validate_alert({"source_ip": "10.0.0.1"})


def test_rejects_bad_ip():
    with pytest.raises(ra.AlertError):
        ra.validate_alert({**SAMPLE, "source_ip": "not-an-ip"})


def test_rejects_bad_severity():
    with pytest.raises(ra.AlertError):
        ra.validate_alert({**SAMPLE, "severity": "extreme"})


# ---------- LLM path ----------------------------------------------------------


def test_llm_decision_is_validated_and_logged():
    client = FakeClient([
        [tool_use("get_source_history", {"source_ip": "10.0.0.1"})],
        [tool_use("submit_decision", decision(), id_="t2")],
    ])
    rec = ra.respond_to_alert(SAMPLE, client=client)
    assert rec["engine"].startswith("llm:")
    assert rec["decision"]["recommended_action"] == "increase_monitoring"
    assert [t["tool"] for t in rec["tool_calls"]] == ["get_source_history", "submit_decision"]
    assert rec["validation_problems"] == []
    logged = [json.loads(l) for l in ra.DECISION_LOG.read_text().splitlines()]
    assert logged[-1]["alert_id"] == rec["alert_id"]


def test_history_from_prior_decisions_is_fed_back_to_llm():
    """Agentic property: the second decision sees the first decision's output."""
    ra.respond_to_alert(SAMPLE, use_llm=False)  # creates history for 10.0.0.1
    client = FakeClient([
        [tool_use("get_source_history", {"source_ip": "10.0.0.1"})],
        [tool_use("submit_decision", decision(), id_="t2")],
    ])
    ra.respond_to_alert(SAMPLE, client=client)
    tool_result_msg = client.calls[1][-1]["content"][0]["content"]
    assert "Port Scan" in tool_result_msg


def test_disallowed_action_is_downgraded():
    bad = decision(action="launch_counter_attack")
    client = FakeClient([[tool_use("submit_decision", bad)]])
    rec = ra.respond_to_alert(SAMPLE, client=client)
    assert rec["decision"]["recommended_action"] == "escalate_to_human"
    assert rec["decision"]["original_action"] == "launch_counter_attack"
    assert rec["validation_problems"]


def test_protected_ip_is_never_blocked():
    alert = {**SAMPLE, "source_ip": "10.0.0.254"}
    client = FakeClient([[tool_use("submit_decision", decision("simulate_block_source", "High"))]])
    rec = ra.respond_to_alert(alert, client=client)
    assert rec["decision"]["recommended_action"] == "escalate_to_human"
    assert not ra.BLOCKLIST_FILE.exists()


def test_block_outside_lab_subnet_is_refused():
    alert = {**SAMPLE, "source_ip": "8.8.8.8"}
    client = FakeClient([[tool_use("submit_decision", decision("simulate_block_source", "High"))]])
    rec = ra.respond_to_alert(alert, client=client)
    assert rec["decision"]["recommended_action"] == "escalate_to_human"


def test_block_is_simulated_not_executed():
    client = FakeClient([[tool_use("submit_decision", decision("simulate_block_source", "High"))]])
    rec = ra.respond_to_alert(SAMPLE, client=client)
    sim = rec["simulated_response"]
    assert sim["executed"] is False
    assert sim["would_run"] == "iptables -A INPUT -s 10.0.0.1 -j DROP"
    assert json.loads(ra.BLOCKLIST_FILE.read_text())[0]["ip"] == "10.0.0.1"


def test_human_can_reject_block():
    client = FakeClient([[tool_use("submit_decision", decision("simulate_block_source", "High"))]])
    rec = ra.respond_to_alert(SAMPLE, client=client, approver=lambda a: False)
    assert rec["simulated_response"]["status"] == "rejected_by_human"
    assert not ra.BLOCKLIST_FILE.exists()


def test_api_failure_falls_back_to_rules():
    class Broken:
        class messages:
            @staticmethod
            def create(**_):
                raise ConnectionError("offline")

    rec = ra.respond_to_alert(SAMPLE, client=Broken())
    assert rec["engine"] == "rule-based"
    assert "LLM call failed" in rec["engine_note"]


# ---------- rule-based fallback ----------------------------------------------


def test_rules_escalate_repeat_offender():
    first = ra.respond_to_alert(SAMPLE, use_llm=False)
    ra.respond_to_alert(SAMPLE, use_llm=False)
    third = ra.respond_to_alert(SAMPLE, use_llm=False)
    assert first["decision"]["risk_level"] == "Medium"
    assert third["decision"]["risk_level"] == "High"


def test_history_since_ignores_older_runs(monkeypatch):
    """A new demo run (RESPONSE_HISTORY_SINCE = its start time) ignores old decisions."""
    ra.respond_to_alert(SAMPLE, use_llm=False)
    ra.respond_to_alert(SAMPLE, use_llm=False)
    monkeypatch.setenv("RESPONSE_HISTORY_SINCE", "2999-01-01T00:00:00+00:00")
    assert ra.get_source_history("10.0.0.1") == []
    fresh = ra.respond_to_alert(SAMPLE, use_llm=False)
    assert fresh["decision"]["risk_level"] == "Medium"
