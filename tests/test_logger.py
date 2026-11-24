"""Run from the repo root:  python3 tests/test_logger.py   (no Mininet, root, or API key)"""
import json, os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
tmp = tempfile.mkdtemp()
for var in ("PIPELINE_LOG_DIR", "ATTACK_LOG_DIR", "RESPONSE_LOG_DIR"):
    os.environ[var] = tmp
sys.path.insert(0, ROOT)
import logger

def write(name, rows, raw=None):
    with open(os.path.join(tmp, name), "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
        if raw:
            fh.write(raw + "\n")

write("attack_log.jsonl", [
    {"timestamp": "2026-11-23T10:00:05+00:00", "event": "run_start", "target": "10.0.0.0/24", "engine": "llm:x"},
    {"timestamp": "2026-11-23T10:00:07+00:00", "event": "step", "status": "ok", "engine": "llm:x",
     "ai_decision": {"tool": "ping_sweep", "input": {"target": "10.0.0.0/24"}, "reasoning": "find hosts"}},
    {"timestamp": "2026-11-23T10:00:09+00:00", "event": "step", "status": "refused", "engine": "llm:x", "problem": "outside lab",
     "ai_decision": {"tool": "port_scan", "input": {"target": "8.8.8.8"}, "reasoning": "try"}},
], raw="{ this line is damaged")
write("response_decisions.jsonl", [
    {"timestamp": "2026-11-23T10:00:08+00:00", "alert_id": "a1", "engine": "rule-based", "tool_calls": [{}],
     "alert": {"alert_type": "port_scan", "source_ip": "10.0.0.1"},
     "decision": {"risk_level": "Medium", "recommended_action": "increase_monitoring"}},
])
logger.log_event("main", "pipeline_start", {"target": "10.0.0.0/24"})

tl = logger.build_timeline()
times = [e["timestamp"] for e in tl]
checks = [
    ("all sources merged (3 attack + 1 response + 1 pipeline)", len(tl) == 5),
    ("sorted by time",                           times == sorted(times)),
    ("damaged line skipped, no crash",           all(e["summary"] is not None for e in tl)),
    ("attack decision shows reasoning",          any("find hosts" in e["summary"] for e in tl)),
    ("refusal shows problem",                    any("REFUSED" in e["summary"] and "outside lab" in e["summary"] for e in tl)),
    ("response decision summarized",             any("Medium -> increase_monitoring" in e["summary"] for e in tl)),
    ("since filter works",                       len(logger.build_timeline(since="2026-11-23T10:00:08+00:00", write=False)) < len(tl)),
    ("timeline.txt written",                     os.path.getsize(os.path.join(tmp, "timeline.txt")) > 0),
    ("timeline.jsonl written",                   len(open(os.path.join(tmp, "timeline.jsonl")).readlines()) == len(tl)),
]
for name, ok in checks:
    print(("PASS  " if ok else "FAIL  ") + name)
print(f"\n{sum(ok for _, ok in checks)}/{len(checks)} passed")
sys.exit(0 if all(ok for _, ok in checks) else 1)
