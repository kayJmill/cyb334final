# Attack Agent (`attack_agent.py`)

CYB 334 Final Project — Track A (Agentic Network Pen-Testing). Owner: Person 1 (Attack).
**Reconnaissance only, inside the isolated Mininet lab.**

```
Attack Agent ──► Monitoring Agent (Snort3) ──► Response Agent
   │
   ├─ Claude API (tool-calling): picks the next scan from the previous results
   │    ping_sweep · port_scan · service_scan · scapy_arp_scan · scapy_syn_probe · finish
   ├─ guardrails: lab subnet only, excluded hosts, port limits, no repeats, step budget
   ├─ runs Nmap / Scapy (fixed commands; the LLM cannot pass raw arguments)
   └─ logs every AI decision, command and result → logs/attack_log.jsonl
```

## What it does

1. You give it a lab target (`10.0.0.2` or `10.0.0.0/24`).
2. Claude chooses one scan tool at a time. After each scan, the structured result (hosts, open ports,
   services, and everything found so far) is sent back to Claude, so **the next scan depends on the
   previous result**. Example: it only runs `service_scan` on ports that a `port_scan` found open.
3. Each tool call includes a `reasoning` sentence, which is logged. That is the "AI decision" record.
4. Every request is checked **before** it runs (see Guardrails). A refused request is not run; Claude
   is told why and picks something else.
5. Claude ends the run with `finish` and a summary.

### Tools

| Tool | Does | Uses |
|---|---|---|
| `ping_sweep` | Which hosts are up (host or subnet) | `nmap -sn` |
| `port_scan` | Open TCP ports on one host (`top100`, `top1000`, `well_known`) | `nmap -sS` (root) or `-sT` |
| `service_scan` | Service/version on given open ports | `nmap -sV --version-light` |
| `scapy_arp_scan` | Live hosts on the local subnet | Scapy ARP |
| `scapy_syn_probe` | Check a few ports (max 20) with a TCP SYN | Scapy |
| `finish` | End the run with a summary | — |

No exploit, brute-force, or Nmap script (NSE) options exist.

### Guardrails

- Target must be inside `LAB_SUBNET` (default `10.0.0.0/24`); subnets larger than /24 are refused.
- `PROTECTED_IPS` and `ATTACK_SELF_IP` are never scanned (the monitor host should be in `PROTECTED_IPS`).
- Ports must be valid numbers (no shell characters); max 64 for `service_scan`, 20 for `scapy_syn_probe`.
- The same scan cannot be run twice.
- Step budget (`ATTACK_MAX_STEPS`, default 12 scan runs).
- Commands run as a list (no shell).

## Setup

Requires Python 3.10+, `nmap`, and (for the Scapy tools) root inside the Mininet host.

```bash
sudo apt install nmap
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...        # your key; do NOT commit it
```

Environment variables: see `.env.example`.

## Running

```bash
# Real run: LLM chooses the scans
sudo -E venv/bin/python attack_agent.py 10.0.0.0/24

# One host
sudo -E venv/bin/python attack_agent.py 10.0.0.2

# No API key / offline: transparent rule-based planner, same tools, guardrails and logs
sudo -E venv/bin/python attack_agent.py 10.0.0.0/24 --mock

# Fewer scans
sudo -E venv/bin/python attack_agent.py 10.0.0.0/24 --max-steps 6
```

Inside Mininet, run it from the attacker host so the traffic crosses the switch where Snort listens:

```
mininet> h1 sudo -E venv/bin/python attack_agent.py 10.0.0.0/24
```

(or `h1.cmd(...)` from `topology.py` / `main.py`).

Without `ANTHROPIC_API_KEY`, or if the API fails mid-run, the agent switches to the rule-based planner
and says so (`engine`, `engine_note`), so the live demo keeps working.

### Calling it from another agent (`main.py`)

```python
from attack_agent import run_attack

report = run_attack("10.0.0.0/24")      # returns the final report dict (also logged)
print(report["findings"])
```

## Output

Final report (printed and logged as the `run_end` event):

```json
{
  "run_id": "3f9a1c02",
  "target": "10.0.0.0/24",
  "engine": "llm:claude-sonnet-5-5",
  "steps_run": 4,
  "summary": "10.0.0.2 runs ssh (22) and Apache httpd (80).",
  "findings": [
    {"ip": "10.0.0.2", "up": true,
     "ports": [{"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "version": null},
               {"port": 80, "protocol": "tcp", "state": "open", "service": "http", "version": "Apache httpd 2.4"}]}
  ]
}
```

## Log (`logs/attack_log.jsonl`, one JSON object per line)

| `event` | Meaning |
|---|---|
| `run_start` | Target, engine, lab subnet, excluded IPs, budget |
| `step` | One scan request: `ai_decision` (tool, input, reasoning), `status` (`ok`/`refused`/`tool_error`), `command`, `result`, `problem` |
| `ai_text` | Any free-text the LLM wrote |
| `ai_finish` | The LLM's `finish` call and summary |
| `engine_fallback` | The API failed; rules took over |
| `run_end` | Final report |

Timestamps let Person 4's central logger line scan times up with Snort alerts and Response Agent decisions.

## Tests

```bash
python3 -m pytest -v
```

The tests fake both the Claude client and the scan tools, so they need no API key, nmap, scapy or Mininet.
They cover guardrails (bad IPs, out-of-lab targets, bad ports, unknown tools), nmap XML parsing, the
rule-based chain (sweep → ports → services), results being fed back to the LLM, refused/repeated scans,
the step budget, API-failure fallback, tool errors, and logging.

To start with a clean log: `rm -rf logs/`.

## Limitations

- Not yet tested against a live Mininet network; the nmap/Scapy calls are covered by fakes only.
- Port scans are TCP only.
- `-sS` and Scapy need root; without root the port scan falls back to `-sT` and Scapy tools fail with a clear error.
- The rule-based planner is deliberately simple and is not the agentic path; the log marks which engine decided.
