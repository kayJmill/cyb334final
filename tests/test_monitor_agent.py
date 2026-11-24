"""Run from the repo root:  python3 tests/test_monitor_agent.py   (no Mininet, Snort, root, or API key; Claude is faked)"""
import copy, json, os, sys, tempfile, time
os.environ["TZ"] = "UTC"; time.tzset()
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TMP = tempfile.mkdtemp()
for var in ("MONITOR_LOG_DIR", "PIPELINE_LOG_DIR", "RESPONSE_LOG_DIR"):
    os.environ[var] = TMP                               # keep the real logs/ folder clean (set BEFORE import)
os.environ.pop("MONITOR_USE_LLM", None)
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path[:0] = [ROOT, os.path.join(ROOT, "shared")]
import monitor_agent as ma
import schemas


def line(ts, proto, src, dst, sid, msg, prio, dport=None):
    d = {"timestamp": ts, "pkt_num": 1, "proto": proto, "dir": "C2S", "src_addr": src, "dst_addr": dst,
         "sid": sid, "msg": msg, "priority": prio, "action": "allow"}
    if dport is not None:
        d["src_port"], d["dst_port"] = 40000, dport
    return json.dumps(d)


LINES = [
    line("11/29-10:00:00.100000", "ICMP", "10.0.0.1", "10.0.0.2", 1000201, "LAB ping sweep (ICMP echo burst)", 3),
    line("11/29-10:00:00.200000", "ICMP", "10.0.0.1", "10.0.0.3", 1000201, "LAB ping sweep (ICMP echo burst)", 3),
    line("11/29-10:00:01.000000", "TCP", "10.0.0.1", "10.0.0.2", 1000202, "LAB TCP SYN port scan", 2, 22),
    line("11/29-10:00:01.100000", "TCP", "10.0.0.1", "10.0.0.2", 1000202, "LAB TCP SYN port scan", 2, 80),
    line("11/29-10:00:05.000000", "TCP", "10.0.0.1", "10.0.0.2", 1000203, "LAB nmap service probe (HTTP)", 2, 80),
]
PATH = os.path.join(TMP, "alert_json.txt")
open(PATH, "w").write("\n".join(LINES) + "\n")


# ---- a fake Claude client -------------------------------------------------
class Block:
    def __init__(self, type, **kw):
        self.type = type
        self.__dict__.update(kw)


class Resp:
    def __init__(self, *blocks):
        self.content = list(blocks)


class FakeClient:
    """script: list of callables(messages) -> Resp, or Exceptions to raise."""
    def __init__(self, script):
        self.script, self.calls, self.seen = list(script), 0, []
        self.messages = self

    def create(self, **kw):
        self.seen.append(copy.deepcopy([m for m in kw["messages"]]) if False else len(kw["messages"]))
        step = self.script[min(self.calls, len(self.script) - 1)]
        self.calls += 1
        if isinstance(step, Exception):
            raise step
        return step(kw["messages"])


def tool(name, **inp):
    return Block("tool_use", name=name, input=inp, id=f"id{abs(hash(name + json.dumps(inp, sort_keys=True))) % 10**6}")


base = ma.get_new_alerts(path=PATH, use_llm=False)
ids = {a["alert_type"]: a["alert_id"] for a in base}
sweep, port, svc = ids["ping_sweep"], ids["port_scan"], ids["service_scan"]


def finding(alert_id, **over):
    f = {"alert_id": alert_id, "severity": "medium", "summary": "ok", "campaign": "",
         "needs_human_review": False, "reasoning": "because"}
    f.update(over)
    return f


def run(findings, **kw):
    client = FakeClient([lambda m: Resp(tool("submit_findings", findings=findings))])
    return ma.get_new_alerts(path=PATH, client=client, use_llm=True, **kw), client


checks = []

# 1 rules only
checks.append(("no LLM: rule-based alerts, schema-valid",
               len(base) == 3 and all(a["monitor_engine"] == "rules" for a in base)
               and all(not schemas.validate_alert(a) for a in base) and ma.LAST_RUN["engine"] == "rules"))

# 2 happy path with a tool round trip
def step1(m): return Resp(tool("get_host_context", ip="10.0.0.1"))
def step2(m):
    ctx = json.loads(m[-1]["content"][0]["content"])
    ok = ctx["ip"] == "10.0.0.1" and len(ctx["alerts_in_this_batch"]) == 3
    note = "context ok" if ok else "context BAD"
    return Resp(tool("submit_findings", findings=[
        finding(sweep, severity="low", summary="h1 swept the lab.", campaign="recon campaign from 10.0.0.1", reasoning=note),
        finding(port, severity="high", summary="10.0.0.1 scanned ports 22 and 80 on 10.0.0.2.", campaign="recon campaign from 10.0.0.1",
                needs_human_review=True, reasoning=note),
        finding(svc, severity="medium", summary="Service probe of 10.0.0.2:80.", campaign="recon campaign from 10.0.0.1", reasoning=note)]))
c = FakeClient([step1, step2])
out = ma.get_new_alerts(path=PATH, client=c, use_llm=True)
by = {a["alert_id"]: a for a in out}
checks.append(("Claude path: tool result fed back, 2 API calls", c.calls == 2 and by[port]["analyst_note"] == "context ok"))
checks.append(("Claude path: campaign + review flag + engine",
               all(a["monitor_engine"] == "llm" and a["campaign"].startswith("recon campaign") for a in out)
               and by[port]["needs_human_review"] is True and by[sweep]["needs_human_review"] is False))
checks.append(("Claude path: merged alerts pass the shared schema", all(not schemas.validate_alert(a) for a in out)))

# 3 guardrails
out, _ = run([finding(port, severity="low")])
p = next(a for a in out if a["alert_id"] == port)
checks.append(("severity is never lowered", p["severity"] == "medium"))
out, _ = run([finding(sweep, severity="critical")])
s = next(a for a in out if a["alert_id"] == sweep)
checks.append(("severity raise capped at one level", s["severity"] == "medium"))   # low -> medium, not critical
out, _ = run([finding("no-such-id"), finding(port)])
checks.append(("unknown alert_id ignored", len(out) == 3 and all(a["alert_id"] != "no-such-id" for a in out)))
out, _ = run([finding(port, summary="10.0.0.99 attacked 10.0.0.2")])
p = next(a for a in out if a["alert_id"] == port)
checks.append(("summary naming a foreign IP is rejected", "10.0.0.99" not in p["summary"] and "10.0.0.99" not in json.dumps(p.get("campaign", ""))))
out, _ = run([finding(port, severity="bogus")])
p = next(a for a in out if a["alert_id"] == port)
checks.append(("invalid severity keeps the rule-based one", p["severity"] == "medium"))

# 4 failure modes always return the rule-based alerts
out = ma.get_new_alerts(path=PATH, client=FakeClient([RuntimeError("API down")]), use_llm=True)
checks.append(("API error -> rule-based alerts", len(out) == 3 and all(a["monitor_engine"] == "rules" for a in out) and "API down" in ma.LAST_RUN["notes"][0]))
out = ma.get_new_alerts(path=PATH, client=FakeClient([lambda m: Resp(Block("text", text="I refuse"))]), use_llm=True)
checks.append(("no submit_findings -> rule-based alerts", len(out) == 3 and all(a["monitor_engine"] == "rules" for a in out)))
out = ma.get_new_alerts(path=PATH, use_llm=True)           # no key, no client
checks.append(("LLM requested without a key -> rule-based alerts", len(out) == 3 and ma.LAST_RUN["engine"] == "rules"))
checks.append(("missing alert file -> no alerts, no crash", ma.get_new_alerts(path=os.path.join(TMP, "nope.txt")) == []))

# 5 history + logging
hist = ma.host_context("10.0.0.1", base)
checks.append(("host_context returns batch alerts and earlier findings",
               len(hist["alerts_in_this_batch"]) == 3 and len(hist["earlier_findings"]) > 0))
checks.append(("findings history file written", os.path.exists(os.path.join(TMP, "monitor_findings.jsonl"))))

# 6 downstream: P3's agent accepts the Claude-enriched alerts
try:
    import response_agent as ra
    enriched, _ = run([finding(port, needs_human_review=True, campaign="recon campaign from 10.0.0.1")])
    checks.append(("P3's agent accepts Claude-enriched alerts",
                   all(not ra.respond_to_alert(dict(a), use_llm=False)["validation_problems"] for a in enriched)))
except ImportError:
    print("(response_agent.py not found; skipping P3 check)")

for name, ok in checks:
    print(("PASS  " if ok else "FAIL  ") + name)
print(f"\n{sum(ok for _, ok in checks)}/{len(checks)} passed")
sys.exit(0 if all(ok for _, ok in checks) else 1)
