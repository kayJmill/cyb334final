"""Validation tests. Use a fake runner, so no Mininet needed:  python3 tests/test_mininet_interface.py"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "network"))
from mininet_interface import run_approved_scan

calls = []
def fake_runner(argv):
    calls.append(argv)
    return 0, "fake nmap output", ""

def case(name, expect_ok, **kw):
    calls.clear()
    r = run_approved_scan(runner=fake_runner, **kw)
    executed = bool(calls)
    passed = (r["ok"] == expect_ok) and (executed == expect_ok)
    print(f"{'PASS' if passed else 'FAIL'}  {name:38} -> {r['error'] or r['command']}")
    return passed

results = [
    case("valid port scan h2",            True,  operation="port_scan", target="10.0.0.2", ports=[22, 80, 443]),
    case("valid ping sweep h3",           True,  operation="ping_sweep", target="10.0.0.3"),
    case("valid service scan",            True,  operation="service_scan", target="10.0.0.2", ports=[80]),
    case("out-of-lab IP 8.8.8.8",         False, operation="port_scan", target="8.8.8.8"),
    case("attacker self-scan 10.0.0.1",   False, operation="port_scan", target="10.0.0.1"),
    case("shell injection in target",     False, operation="port_scan", target="10.0.0.2; rm -rf /"),
    case("hostname instead of IP",        False, operation="port_scan", target="google.com"),
    case("CIDR range",                    False, operation="ping_sweep", target="10.0.0.0/24"),
    case("unapproved op (exploit)",       False, operation="exploit", target="10.0.0.2"),
    case("flag injection as operation",   False, operation="port_scan --script vuln", target="10.0.0.2"),
    case("port 0",                        False, operation="port_scan", target="10.0.0.2", ports=[0]),
    case("port 70000",                    False, operation="port_scan", target="10.0.0.2", ports=[70000]),
    case("string port",                   False, operation="port_scan", target="10.0.0.2", ports=["80;ls"]),
    case("too many ports",                False, operation="port_scan", target="10.0.0.2", ports=list(range(1, 200))),
    case("None target",                   False, operation="port_scan", target=None),
]
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
