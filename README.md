# CYB 334 Final Project: Agentic Network Pen-Testing (Track A)

A small multi-agent system (CrewAI) that runs an **attack -> detect -> respond** cycle
inside an isolated Mininet lab. All traffic stays inside the lab; nothing touches real hosts.

> **Lab-only rule:** No scanning of campus, internet, or personal devices. Any exploitation
> step would need explicit human approval and must be logged. Current scope is
> reconnaissance/detection only.

## Team and ownership

| Person | Role | Files |
|---|---|---|
| P1 | Attack Agent | `attack_agent.py`, `attack_tools.py` |
| P2 | Monitoring Agent | `monitor_agent.py`, `monitoring_tools.py`, `local.rules` |
| P3 | Response Agent | `response_agent.py`, `response_tools.py` |
| P4 | Integration / infrastructure | `network/`, `shared/`, `logs/`, `main.py`, CrewAI Flow |

## Lab network

| Host | IP | Role |
|---|---|---|
| h1 | 10.0.0.1 | Attacker (agents run scans from here) |
| h2 | 10.0.0.2 | Web server (HTTP on port 80, returns `Hello from Host 2`) |
| h3 | 10.0.0.3 | Third lab host |
| s1 | n/a | Open vSwitch. `s1-eth2` connects to h2 (proposed Snort capture point) |

## Repo layout

```
network/
  topology.py            Builds the Mininet lab (h1, h2, h3, s1) and opens the CLI
  mininet_interface.py   ONLY way agents touch the lab (approved scans + validation)
  health_check.py        Fixed HTTP check h1 -> h2
tests/
  test_mininet_interface.py   Offline validation tests (no Mininet needed)
shared/                  Shared schemas (JSON alert format), coming next
snort/                   Snort3 config and rules (P2)
logs/                    Agent decisions and tool calls (logs are git-ignored)
response_agent.py        P3's work in progress
```

## Setup (Ubuntu VM)

```bash
sudo apt update
sudo apt install -y mininet openvswitch-switch nmap python3-pip git
git clone https://github.com/kayJmill/cyb334final.git cyb334final
cd cyb334final
```

Already cloned? Get the latest work before you start, every session:

```bash
git pull
```

## Running the lab

Always run from the project root (`cyb334final/`).

**Terminal 1: start the lab**

```bash
sudo python3 network/topology.py
```

At the `mininet>` prompt, start the web server on h2. **This must be redone every time
the lab is restarted**, because the server dies with it:

```
mininet> h2 mkdir -p /tmp/h2web
mininet> h2 echo "Hello from Host 2" > /tmp/h2web/index.html
mininet> h2 python3 -m http.server 80 --directory /tmp/h2web > /tmp/h2.log 2>&1 &
```

Then verify (requests are logged to `/tmp/h2.log` inside h2; view with `h2 cat /tmp/h2.log`):

```
mininet> pingall
mininet> h2 ss -ltn | grep :80
mininet> h1 python3 network/health_check.py
```

If startup fails with `RTNETLINK answers: File exists`, run `sudo mn -c` and start again.
Always leave the lab with `exit`, not by closing the terminal.

Expected: `HTTP check passed: Hello from Host 2`. Leave this terminal open.

**Terminal 2: use the approved interface**

```bash
sudo python3 -c "from network.mininet_interface import *; print(run_approved_scan('port_scan','10.0.0.2',[22,80]))"
```

`sudo` is required because commands are run inside h1 with `mnexec`.
If it says host h1 not found, check `pgrep -af mininet:h1` and make sure Terminal 1 is running.

**Offline tests (no Mininet or root needed)**

```bash
python3 tests/test_mininet_interface.py     # expect: 15/15 passed
```

## For P1 (Attack Agent): how to use the network

Do **not** build your own way of reaching the hosts. Import and call one function:

```python
from network.mininet_interface import run_approved_scan

result = run_approved_scan(operation, target, ports=None, log=None)
```

| Argument | Allowed values |
|---|---|
| `operation` | `"ping_sweep"`, `"port_scan"`, `"service_scan"` |
| `target` | `"10.0.0.2"` or `"10.0.0.3"` (anything else is rejected) |
| `ports` | optional list of ints 1-65535, max 100 (ignored by `ping_sweep`) |
| `log` | optional callable that receives a dict for every request |

Returns a dict, never raises:

```python
{"ok": bool, "operation": str, "target": str, "ports": list|None,
 "command": str, "stdout": str, "error": str|None, "duration": float}
```

- A bad request returns `ok: False` and `error: "REJECTED: ..."`. Feed that back to the
  LLM so it can correct itself.
- Wrap `run_approved_scan` as the agent's **only** tool. The LLM must never be able to run
  arbitrary commands.
- Run your code as root (`sudo`) from the project root.
- What we need back from you: a working CrewAI Attack Agent, its tool definitions,
  input/output format, LLM config, a demo of adaptive recon (the agent chooses its next
  scan based on earlier results), and logs of each decision and tool call.

## For P3 (Response Agent): what you receive

P3 does **not** need Mininet for the MVP. You receive structured alert findings from P2
and return a decision.

- Input: a JSON alert following the shared schema in `shared/` (**not published yet**; P4
  will push `shared/schemas.py` and sample alerts next. Until then, build against your own
  sample alerts and keep fields easy to rename).
- Output we need: risk classification, response recommendation, explanation of the decision,
  as structured output.
- Any blocking action stays inside the lab and must be simulated or approved, per the
  project's authorization controls.

## Status

| Component | State |
|---|---|
| Mininet topology (3 hosts, 1 switch) | Done |
| Approved scan execution + target validation | Done. Offline tests pass; real-lab h1 test passed (scans verified from 10.0.0.1) |
| Shared JSON schema (`schemas.py`) | Done (P4) |
| Central logger (`logger.py`) | Next (P4) |
| Snort3 rules and config | P2 |
| Attack Agent | P1 |
| Response Agent | P3 (in progress) |
| CrewAI Flow / `main.py` | After agents are ready (P4) |

## Git workflow

- `git pull` before you start working, then `git add`, `git commit`, `git push` when done.
- Only edit your own files. Ask the file's owner before changing someone else's.
- Don't commit zip files; commit the code itself so everyone can see changes.
