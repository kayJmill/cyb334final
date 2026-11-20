"""
Tests for attack_agent.py. No API key, nmap, scapy or Mininet needed:
the Claude client and the scan tools are faked.
Run:  python -m pytest -v
"""

import json
from types import SimpleNamespace

import pytest

import attack_agent as aa

NMAP_SWEEP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host><status state="up"/><address addr="10.0.0.2" addrtype="ipv4"/></host>
  <host><status state="up"/><address addr="10.0.0.3" addrtype="ipv4"/></host>
</nmaprun>"""

NMAP_PORTS_XML = """<?xml version="1.0"?>
<nmaprun>
  <host><status state="up"/><address addr="10.0.0.2" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4"/></port>
      <port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port>
    </ports>
  </host>
</nmaprun>"""


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Each test gets its own log directory, lab subnet and excluded list."""
    monkeypatch.setattr(aa, "LOG_DIR", tmp_path)
    monkeypatch.setattr(aa, "ATTACK_LOG", tmp_path / "attack_log.jsonl")
    monkeypatch.setattr(aa, "EXCLUDED_IPS", {"10.0.0.254"})
    monkeypatch.setattr(aa, "STEP_DELAY", 0)
    return tmp_path


def read_log(tmp_path):
    return [json.loads(line) for line in (tmp_path / "attack_log.jsonl").read_text().splitlines()]


# ---------- fakes -------------------------------------------------------------


def tool_use(name, inp, id_="t1"):
    return SimpleNamespace(type="tool_use", name=name, input=inp, id=id_)


class FakeClient:
    """Plays back scripted LLM responses and records the messages it was sent."""

    def __init__(self, scripted):
        self.scripted = list(scripted)
        self.calls = []
        self.messages = self

    def create(self, **kwargs):
        self.calls.append(json.loads(json.dumps(kwargs["messages"], default=str)))
        return SimpleNamespace(content=self.scripted.pop(0), stop_reason="tool_use")


class BrokenClient:
    def __init__(self):
        self.messages = self

    def create(self, **kwargs):
        raise ConnectionError("no network")


def fake_executors(log=None):
    """Tool functions that return canned results instead of running nmap/scapy."""
    log = log if log is not None else []

    def sweep(args, runner):
        log.append(("ping_sweep", args))
        return "nmap -sn ...", aa.parse_nmap_xml(NMAP_SWEEP_XML)

    def port_scan(args, runner):
        log.append(("port_scan", args))
        if args["target"] == "10.0.0.2":
            return "nmap -sS ...", aa.parse_nmap_xml(NMAP_PORTS_XML)
        return "nmap -sS ...", [{"ip": args["target"], "up": True, "ports": []}]

    def service_scan(args, runner):
        log.append(("service_scan", args))
        return "nmap -sV ...", aa.parse_nmap_xml(NMAP_PORTS_XML)

    return {"ping_sweep": sweep, "port_scan": port_scan, "service_scan": service_scan}


# ---------- guardrails --------------------------------------------------------


@pytest.mark.parametrize("target", ["8.8.8.8", "192.168.1.5", "10.0.1.5", "10.0.0.254", "not-an-ip", "::1"])
def test_bad_hosts_refused(target):
    with pytest.raises(aa.GuardrailError):
        aa.validate_host(target)


def test_good_host_accepted():
    assert aa.validate_host("10.0.0.2") == "10.0.0.2"


def test_subnet_must_be_inside_lab_and_small():
    assert aa.validate_target("10.0.0.0/24") == "10.0.0.0/24"
    with pytest.raises(aa.GuardrailError):
        aa.validate_target("10.0.0.0/8")
    with pytest.raises(aa.GuardrailError):
        aa.validate_target("192.168.0.0/24")


@pytest.mark.parametrize("ports", ["22; rm -rf /", "0", "70000", "80-20", "", "a,b", "1-100"])
def test_bad_ports_refused(ports):
    with pytest.raises(aa.GuardrailError):
        aa.validate_ports(ports, 64)


def test_ports_normalised():
    assert aa.validate_ports("80, 22,80,8000-8002", 64) == ("22,80,8000,8001,8002", [22, 80, 8000, 8001, 8002])


def test_unknown_tool_refused():
    with pytest.raises(aa.GuardrailError):
        aa.validate_request("run_exploit", {"target": "10.0.0.2"})


def test_run_attack_refuses_outside_target():
    with pytest.raises(aa.GuardrailError):
        aa.run_attack("8.8.8.8", use_llm=False, executors=fake_executors())


# ---------- parsing -----------------------------------------------------------


def test_parse_nmap_xml_keeps_only_open_ports():
    hosts = aa.parse_nmap_xml(NMAP_PORTS_XML)
    assert hosts[0]["ip"] == "10.0.0.2"
    assert [p["port"] for p in hosts[0]["ports"]] == [22, 80]
    assert hosts[0]["ports"][1]["version"] == "Apache httpd 2.4"


def test_parse_nmap_xml_bad_input():
    with pytest.raises(aa.ToolError):
        aa.parse_nmap_xml("not xml")


# ---------- rule-based (mock) run --------------------------------------------


def test_mock_run_chains_sweep_then_ports_then_services(isolated):
    calls = []
    report = aa.run_attack("10.0.0.0/24", use_llm=False, executors=fake_executors(calls))
    tools = [c[0] for c in calls]
    assert tools[0] == "ping_sweep"
    assert tools.count("port_scan") == 2  # one per live host
    assert tools[-1] == "service_scan"    # only 10.0.0.2 had open ports
    assert [c[1]["target"] for c in calls if c[0] == "service_scan"] == ["10.0.0.2"]
    assert [c[1]["ports"] for c in calls if c[0] == "service_scan"] == ["22,80"]
    assert report["engine"] == "rule-based"


def test_no_api_key_falls_back_with_note(isolated, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    report = aa.run_attack("10.0.0.0/24", executors=fake_executors())
    assert report["engine"] == "rule-based"
    assert "No ANTHROPIC_API_KEY" in report["engine_note"]


def test_mock_run_logs_everything(isolated):
    aa.run_attack("10.0.0.0/24", use_llm=False, executors=fake_executors())
    log = read_log(isolated)
    events = [r["event"] for r in log]
    assert events[0] == "run_start" and events[-1] == "run_end"
    steps = [r for r in log if r["event"] == "step"]
    assert len(steps) == 4
    assert all(s["ai_decision"]["reasoning"] and s["command"] and s["status"] == "ok" for s in steps)
    assert log[-1]["findings"][0]["ports"][0]["port"] == 22


def test_excluded_host_not_scanned_by_rules(isolated, monkeypatch):
    calls = []
    execs = fake_executors(calls)
    sweep_with_monitor = aa.parse_nmap_xml(NMAP_SWEEP_XML) + [{"ip": "10.0.0.254", "up": True, "ports": []}]
    execs["ping_sweep"] = lambda a, r: ("nmap -sn", sweep_with_monitor)
    aa.run_attack("10.0.0.0/24", use_llm=False, executors=execs)
    assert "10.0.0.254" not in [c[1]["target"] for c in calls]


def test_step_budget_enforced(isolated):
    calls = []
    report = aa.run_attack("10.0.0.0/24", use_llm=False, max_steps=2, executors=fake_executors(calls))
    assert len(calls) == 2
    assert report["steps_run"] == 2


# ---------- LLM run -----------------------------------------------------------


def test_llm_run_next_scan_uses_previous_result(isolated):
    """The result of scan 1 must be sent back to the LLM before it picks scan 2."""
    client = FakeClient([
        [tool_use("ping_sweep", {"target": "10.0.0.0/24", "reasoning": "Find live hosts."}, "a")],
        [tool_use("port_scan", {"target": "10.0.0.2", "scope": "top100",
                                "reasoning": "10.0.0.2 was up."}, "b")],
        [tool_use("service_scan", {"target": "10.0.0.2", "ports": "22,80",
                                   "reasoning": "22 and 80 were open."}, "c")],
        [tool_use("finish", {"summary": "10.0.0.2 runs ssh and http."}, "d")],
    ])
    report = aa.run_attack("10.0.0.0/24", client=client, executors=fake_executors())
    assert report["engine"].startswith("llm:")
    assert report["summary"] == "10.0.0.2 runs ssh and http."
    assert report["steps_run"] == 3
    # The second request to the LLM contains the sweep result (10.0.0.3 is only in that result).
    second_call = json.dumps(client.calls[1])
    assert "10.0.0.3" in second_call and "tool_runs_left" in second_call
    # The third contains the open ports from the port scan.
    assert '\\"port\\": 80' in json.dumps(client.calls[2]) or "80" in json.dumps(client.calls[2])


def test_llm_ai_decisions_logged(isolated):
    client = FakeClient([
        [SimpleNamespace(type="text", text="Starting with host discovery."),
         tool_use("ping_sweep", {"target": "10.0.0.0/24", "reasoning": "Find live hosts."})],
        [tool_use("finish", {"summary": "done"})],
    ])
    aa.run_attack("10.0.0.0/24", client=client, executors=fake_executors())
    log = read_log(isolated)
    step = next(r for r in log if r["event"] == "step")
    assert step["ai_decision"]["reasoning"] == "Find live hosts."
    assert step["engine"].startswith("llm:")
    assert any(r["event"] == "ai_text" for r in log)
    assert any(r["event"] == "ai_finish" for r in log)


def test_llm_refused_scan_is_reported_back_and_not_run(isolated):
    calls = []
    client = FakeClient([
        [tool_use("port_scan", {"target": "8.8.8.8", "scope": "top100", "reasoning": "x"}, "a")],
        [tool_use("finish", {"summary": "stopped"}, "b")],
    ])
    report = aa.run_attack("10.0.0.0/24", client=client, executors=fake_executors(calls))
    assert calls == []                       # nothing ran
    assert report["steps_run"] == 0
    assert "REFUSED" in json.dumps(client.calls[1])  # the LLM was told why
    step = next(r for r in read_log(isolated) if r["event"] == "step")
    assert step["status"] == "refused" and "outside the lab subnet" in step["problem"]


def test_llm_repeat_scan_refused(isolated):
    calls = []
    same = {"target": "10.0.0.0/24", "reasoning": "again"}
    client = FakeClient([
        [tool_use("ping_sweep", same, "a")],
        [tool_use("ping_sweep", same, "b")],
        [tool_use("finish", {"summary": "ok"}, "c")],
    ])
    aa.run_attack("10.0.0.0/24", client=client, executors=fake_executors(calls))
    assert [c[0] for c in calls] == ["ping_sweep"]
    assert "already run" in json.dumps(client.calls[2])


def test_llm_budget_enforced(isolated):
    calls = []
    client = FakeClient([
        [tool_use("ping_sweep", {"target": "10.0.0.0/24", "reasoning": "r"}, "a")],
        [tool_use("port_scan", {"target": "10.0.0.2", "scope": "top100", "reasoning": "r"}, "b")],
        [tool_use("port_scan", {"target": "10.0.0.3", "scope": "top100", "reasoning": "r"}, "c")],
    ])
    report = aa.run_attack("10.0.0.0/24", client=client, max_steps=2, executors=fake_executors(calls))
    assert len(calls) == 2
    assert report["steps_run"] == 2


def test_llm_failure_falls_back_to_rules(isolated):
    calls = []
    report = aa.run_attack("10.0.0.0/24", client=BrokenClient(), executors=fake_executors(calls))
    assert "fallback" in report["engine"]
    assert "LLM call failed" in report["engine_note"]
    assert [c[0] for c in calls][0] == "ping_sweep"
    assert report["steps_run"] == 4


def test_tool_error_reported_to_llm(isolated):
    def boom(args, runner):
        raise aa.ToolError("nmap is not installed on this machine.")

    client = FakeClient([
        [tool_use("ping_sweep", {"target": "10.0.0.0/24", "reasoning": "r"}, "a")],
        [tool_use("finish", {"summary": "could not scan"}, "b")],
    ])
    report = aa.run_attack("10.0.0.0/24", client=client, executors={"ping_sweep": boom})
    assert "TOOL ERROR" in json.dumps(client.calls[1])
    assert report["steps_run"] == 0


def test_summary_is_honest_when_nothing_ran(isolated):
    def boom(args, runner):
        raise aa.ToolError("nmap is not installed on this machine.")

    report = aa.run_attack("10.0.0.0/24", use_llm=False, executors={"ping_sweep": boom})
    assert report["steps_run"] == 0
    assert "No scans completed" in report["summary"]
