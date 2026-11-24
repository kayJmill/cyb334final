"""Run from the repo root:  python3 tests/test_monitor_fallback.py   (no Mininet, Snort, root, or API key)"""
import json, os, sys, tempfile, time
os.environ["TZ"] = "UTC"; time.tzset()                 # make Snort's local timestamps deterministic
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path[:0] = [ROOT, os.path.join(ROOT, "shared")]
import monitor_fallback as mf
import schemas

YEAR = time.strftime("%Y")
def line(ts, proto, src, dst, sid, msg, prio, dport=None):
    d = {"timestamp": ts, "pkt_num": 1, "proto": proto, "dir": "C2S", "src_addr": src,
         "dst_addr": dst, "sid": sid, "msg": msg, "priority": prio, "action": "allow"}
    if dport is not None:
        d["src_port"], d["dst_port"] = 40000, dport
    return json.dumps(d)

lines = [
    line("11/29-10:00:00.100000", "ICMP", "10.0.0.1", "10.0.0.2", 1000201, "LAB ping sweep (ICMP echo burst)", 3),
    line("11/29-10:00:00.200000", "ICMP", "10.0.0.1", "10.0.0.3", 1000201, "LAB ping sweep (ICMP echo burst)", 3),
    line("11/29-10:00:01.000000", "TCP", "10.0.0.1", "10.0.0.2", 1000202, "LAB TCP SYN port scan", 2, 22),
    line("11/29-10:00:01.100000", "TCP", "10.0.0.1", "10.0.0.2", 1000202, "LAB TCP SYN port scan", 2, 80),
    line("11/29-10:00:01.200000", "TCP", "10.0.0.1", "10.0.0.2", 1000202, "LAB TCP SYN port scan", 2, 443),
    line("11/29-10:00:01.300000", "TCP", "10.0.0.1", "10.0.0.3", 1000202, "LAB TCP SYN port scan", 2, 22),
    line("11/29-10:00:05.000000", "TCP", "10.0.0.1", "10.0.0.2", 1000203, "LAB nmap service probe (HTTP)", 2, 80),
    line("11/29-10:00:06.000000", "ICMP", "fe80::1", "ff02::2", 1000201, "LAB ping sweep (ICMP echo burst)", 3),   # IPv6 noise
    "{ this line is damaged",
    line("11/29-10:00:07.000000", "ICMP", "10.0.0.3", "10.0.0.2", 1000201, "LAB ping sweep (ICMP echo burst)", 3),  # one host only
    line("11/29-10:00:08.000000", "TCP", "10.0.0.3", "10.0.0.2", 999999, "Some other rule says port scan", 0, 8080),  # keyword classify, no priority
]
tmp = tempfile.mkdtemp(); path = os.path.join(tmp, "alert_json.txt")
open(path, "w").write("\n".join(lines) + "\n")
alerts = mf.get_new_alerts(path=path)
by = {(a["source_ip"], a["alert_type"], a["destination_ip"]): a for a in alerts}

sweep = by.get(("10.0.0.1", "ping_sweep", "10.0.0.2"))
scan_h2 = by.get(("10.0.0.1", "port_scan", "10.0.0.2"))
scan_h3 = by.get(("10.0.0.1", "port_scan", "10.0.0.3"))
svc = by.get(("10.0.0.1", "service_scan", "10.0.0.2"))
single = by.get(("10.0.0.3", "icmp_echo", "10.0.0.2"))
kw = [a for a in alerts if a.get("ports") == [8080]]

checks = [
    ("every alert passes the shared schema",   all(not schemas.validate_alert(a) for a in alerts)),
    ("IPv6 + damaged lines ignored",           len(alerts) == 6),
    ("sweep of 2 hosts -> one ping_sweep",     bool(sweep) and sweep["targets"] == ["10.0.0.2", "10.0.0.3"] and sweep["event_count"] == 2),
    ("port scan grouped per target (h2)",      bool(scan_h2) and scan_h2["ports"] == [22, 80, 443] and scan_h2["event_count"] == 3),
    ("port scan grouped per target (h3)",      bool(scan_h3) and scan_h3["ports"] == [22]),
    ("service scan detected",                  bool(svc) and svc["ports"] == [80]),
    ("single-host ping is not a sweep",        bool(single) and single["severity"] == "low"),
    ("keyword classification, no priority",    len(kw) == 1 and kw[0]["alert_type"] == "port_scan" and kw[0]["severity"] == "medium"),
    ("priority 2 -> medium, priority 3 -> low", scan_h2["severity"] == "medium" and sweep["severity"] == "low"),
    ("timestamps are ISO UTC",                 scan_h2["first_seen"] == f"{YEAR}-11-29T10:00:01+00:00"),
    ("since filter drops older lines",         len(mf.get_new_alerts(since=f"{YEAR}-11-29T10:00:05+00:00", path=path)) == 3),
    ("missing file -> no alerts, no crash",    mf.get_new_alerts(path=os.path.join(tmp, "nope.txt")) == []),
]
big = os.path.join(tmp, "big.txt")
open(big, "w").write("\n".join(line(f"11/29-11:00:{i//10:02d}.{i%10}00000", "TCP", "10.0.0.1", "10.0.0.2", 1000202, "LAB TCP SYN port scan", 2, 1000 + i) for i in range(60)) + "\n")
b = mf.get_new_alerts(path=big)
checks.append(("60-packet scan is bumped to high", len(b) == 1 and b[0]["event_count"] == 60 and b[0]["severity"] == "high"))
try:
    os.environ["RESPONSE_LOG_DIR"] = tmp          # keep the real logs/ folder clean (set BEFORE import)
    import response_agent as ra
    checks.append(("P3's agent accepts converted alerts", all(not ra.respond_to_alert(dict(a), use_llm=False)["validation_problems"] for a in alerts)))
except ImportError:
    print("(response_agent.py not found; skipping P3 check)")

for name, ok in checks:
    print(("PASS  " if ok else "FAIL  ") + name)
print(f"\n{sum(ok for _, ok in checks)}/{len(checks)} passed")
sys.exit(0 if all(ok for _, ok in checks) else 1)
