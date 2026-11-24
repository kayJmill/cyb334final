"""
Tests for agent_nmap_runner (P1's Attack Agent -> h1). No Mininet, nmap, or API key needed.
Run from the repo root:  python3 tests/test_agent_runner.py
"""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
os.environ["ATTACK_LOG_DIR"] = tempfile.mkdtemp()          # keep real logs clean
sys.path[:0] = [os.path.join(ROOT, "network"), ROOT]
if os.path.exists(os.path.join(ROOT, "attack_agent", "attack_agent.py")):   # agent lives in a subfolder
    sys.path.insert(0, os.path.join(ROOT, "attack_agent"))
import mininet_interface as mi
try:
    import attack_agent as aa
except ImportError:
    aa = None

SWEEP_XML = ('<nmaprun><host><status state="up"/><address addr="10.0.0.2" addrtype="ipv4"/></host>'
             '<host><status state="up"/><address addr="10.0.0.3" addrtype="ipv4"/></host></nmaprun>')
PORT_XML = ('<nmaprun><host><status state="up"/><address addr="10.0.0.2" addrtype="ipv4"/><ports>'
            '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>'
            '</ports></host></nmaprun>')
EXECUTED = []

def fake_mnexec(argv):                                       # stands in for "run inside h1"
    EXECUTED.append(argv)
    return 0, (SWEEP_XML if "-sn" in argv else PORT_XML), ""
mi.mnexec_runner = fake_mnexec

def rejected(cmd):
    try:
        mi.validate_agent_nmap_command(cmd); return False
    except mi.ValidationError:
        return True

checks = [
 ("sweep of lab /24 accepted",      not rejected(["nmap","-n","-sn","-oX","-","10.0.0.0/24"])),
 ("port scan accepted",             not rejected(["nmap","-n","-Pn","-sS","--top-ports","100","-oX","-","10.0.0.2"])),
 ("service scan accepted",          not rejected(["nmap","-n","-Pn","-sV","--version-light","-p","22,80","-oX","-","10.0.0.2"])),
 ("sweep with --exclude accepted",  not rejected(["nmap","-n","-sn","--exclude","10.0.0.1","-oX","-","10.0.0.0/24"])),
 ("NSE script rejected",            rejected(["nmap","-sV","--script","vuln","-oX","-","10.0.0.2"])),
 ("output-to-file rejected",        rejected(["nmap","-n","-sn","-oN","/tmp/x","10.0.0.2"])),
 ("non-nmap command rejected",      rejected(["bash","-c","id","10.0.0.2"])),
 ("outside IP rejected",            rejected(["nmap","-n","-sn","-oX","-","8.8.8.8"])),
 ("attacker self-scan rejected",    rejected(["nmap","-n","-Pn","-sS","-oX","-","10.0.0.1"])),
 ("/8 subnet rejected",             rejected(["nmap","-n","-sn","-oX","-","10.0.0.0/8"])),
 ("shell metachar target rejected", rejected(["nmap","-n","-sn","-oX","-","10.0.0.2;ls"])),
 ("bad port string rejected",       rejected(["nmap","-n","-Pn","-sV","-p","22;ls","-oX","-","10.0.0.2"])),
 ("too many top-ports rejected",    rejected(["nmap","-n","-Pn","-sS","--top-ports","65535","-oX","-","10.0.0.2"])),
]

if aa is None:
    print("(attack_agent.py not found in repo root; skipping P1 integration checks)")
else:
    # Every command P1's real tool templates build must pass our validator.
    seen = []
    def capture(cmd):
        seen.append(cmd); return "<nmaprun></nmaprun>"
    aa.tool_ping_sweep({"target": "10.0.0.0/24"}, capture)
    aa.tool_port_scan({"target": "10.0.0.2", "scope": "top100"}, capture)
    aa.tool_port_scan({"target": "10.0.0.2", "scope": "well_known"}, capture)
    aa.tool_service_scan({"target": "10.0.0.2", "ports": "22,80"}, capture)
    checks.append(("all of P1's command templates pass", all(not rejected(c) for c in seen)))

    # Full agent run (rule-based planner) with nmap executed through our runner.
    aa.EXCLUDED_IPS = {"10.0.0.1"}
    aa.STEP_DELAY = 0
    EXECUTED.clear()
    report = aa.run_attack("10.0.0.0/24", use_llm=False, runner=mi.agent_nmap_runner)
    checks.append(("agent run completes through h1 runner", report["steps_run"] == 4 and EXECUTED != []))
    checks.append(("agent found 10.0.0.2 port 80",
                   any(h["ip"] == "10.0.0.2" and h["ports"] and h["ports"][0]["port"] == 80 for h in report["findings"])))

for name, ok in checks:
    print(("PASS  " if ok else "FAIL  ") + name)
print(f"\n{sum(ok for _, ok in checks)}/{len(checks)} passed")
sys.exit(0 if all(ok for _, ok in checks) else 1)
