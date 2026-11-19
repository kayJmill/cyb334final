"""
Run:  python3 tests/test_schemas.py     (no Mininet, root, or API key needed)

1. Sample alerts follow the shared schema.
2. Bad alerts/decisions are rejected.
3. If response_agent.py is in the repo root, P3's agent accepts every sample
   alert (rule-based mode) and its decisions follow the DECISION schema.
"""
import copy, json, os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
os.environ["RESPONSE_LOG_DIR"] = tempfile.mkdtemp()      # keep real logs clean
sys.path.insert(0, os.path.join(ROOT, "shared"))
sys.path.insert(0, ROOT)
from schemas import validate_alert, validate_decision

alerts = json.load(open(os.path.join(ROOT, "shared", "sample_alerts.json")))
checks = [(f"sample {a['alert_id']} valid", not validate_alert(a)) for a in alerts]

def mutated(**kw):
    a = copy.deepcopy(alerts[0]); a.update(kw); return a
checks += [
    ("bad source IP rejected",      bool(validate_alert(mutated(source_ip="nope")))),
    ("bad severity rejected",       bool(validate_alert(mutated(severity="extreme")))),
    ("empty alert_type rejected",   bool(validate_alert(mutated(alert_type="")))),
    ("string port count rejected",  bool(validate_alert(mutated(event_count="3")))),
    ("bad timestamp rejected",      bool(validate_alert(mutated(timestamp="yesterday")))),
    ("missing field rejected",      bool(validate_alert({k: v for k, v in alerts[0].items() if k != "severity"}))),
]
good = {"classification": "Suspicious reconnaissance", "risk_level": "Medium",
        "recommended_action": "increase_monitoring", "reason": "Port scan.", "confidence": 0.6}
checks += [
    ("valid decision accepted",     not validate_decision(good)),
    ("unknown action rejected",     bool(validate_decision({**good, "recommended_action": "run_exploit"}))),
    ("lowercase risk rejected",     bool(validate_decision({**good, "risk_level": "medium"}))),
    ("confidence > 1 rejected",     bool(validate_decision({**good, "confidence": 2}))),
]

try:
    import response_agent as ra
except ImportError:
    print("(response_agent.py not found in repo root; skipping P3 compatibility checks)")
else:
    for a in alerts:
        rec = ra.respond_to_alert(copy.deepcopy(a), use_llm=False)
        errs = validate_decision(rec["decision"])
        checks.append((f"P3 agent handles {a['alert_id']} ({a['alert_type']})", not errs and not rec["validation_problems"]))

for name, ok in checks:
    print(("PASS  " if ok else "FAIL  ") + name)
print(f"\n{sum(ok for _, ok in checks)}/{len(checks)} passed")
sys.exit(0 if all(ok for _, ok in checks) else 1)
