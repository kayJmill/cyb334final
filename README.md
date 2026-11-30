# CYB 334 Final Project: Agentic Network Pen-Testing (Track A)

Three agents run an **attack -> detect -> respond** cycle inside an isolated Mininet lab.
The attack, monitor and response agents all use Claude with tool-calling; each has a rule-based fallback so
the pipeline also runs with no API key. All traffic stays inside the lab; nothing touches real hosts.

> **Lab-only rule:** No scanning of campus, internet, or personal devices. Current scope is
> reconnaissance and detection only. Blocking is simulated, never applied.

## Team and ownership

| Person | Role | Files |
|---|---|---|
| P1 Nykhirie | Attack Agent | `attack_agent/attack_agent.py` (+ its README and tests) |
| P2 Kate | Monitoring | Completed by P4 (see `monitor_agent.py`, `snort/`) |
| P3 Kaylen | Response Agent | `response_agent.py`, `test_response_agent.py`, `README_response_agent.md` |
| P4 Sam | Integration | `network/`, `shared/`, `main.py`, `logger.py`, `monitor_agent.py`, `monitor_fallback.py`, `snort/` rules and setup, `tests/` |

## Lab network

| Host | IP | Role |
|---|---|---|
| h1 | 10.0.0.1 | Attacker (scans run from here) |
| h2 | 10.0.0.2 | Web server (HTTP on port 80, returns `Hello from Host 2`) |
| h3 | 10.0.0.3 | Third lab host |
| s1 | n/a | Open vSwitch. Snort captures on `s1-eth1` (h1's link, sees traffic to h2 and h3) |

## Pipeline

```
attack agent (P1) -> Mininet lab (h1 -> h2/h3) -> Snort3 -> monitor (alert grouping) -> response agent (P3)
                                  main.py runs the stages in order; logger.py merges the logs
```

- Scans reach the lab only through `network/mininet_interface.py` (approved operations,
  lab targets only, validation).
- Snort writes one alert per packet. `monitor_agent.py` is the monitoring agent. Its rule-based core
  (`monitor_fallback.py`) groups them into one alert per activity (ping sweep, port scan, service scan)
  in the shared format from `shared/schemas.py`. With `--llm`, a Claude analyst adds a summary, links
  related alerts into a campaign, and flags alerts for human review. It cannot create alerts, lower a
  severity or invent IPs (checked in code); on any problem the rule-based alerts are used unchanged.
- If no Snort output exists, `main.py` falls back to `shared/sample_alerts.json`.

## Repo layout

```
main.py                  Runs attack -> monitor -> response, prints the merged timeline
logger.py                log_event() and build_timeline() (logs/timeline.txt)
monitor_agent.py         Monitoring agent: rule-based core + optional Claude analyst
monitor_fallback.py      Rule-based grouping of Snort JSON alerts (used by monitor_agent)
response_agent.py        P3's response agent
test_response_agent.py   P3's tests
attack_agent/            P1's attack agent
network/
  topology.py            Builds the Mininet lab (h1, h2, h3, s1) and opens the CLI
  mininet_interface.py   The ONLY way agents touch the lab
  health_check.py        Fixed HTTP check h1 -> h2
shared/                  schemas.py and sample_alerts.json
snort/                   run_snort.sh, rule files, snort/README.md
tests/                   Offline tests (no Mininet, root or API key needed)
logs/                    Run logs (git-ignored)
```

## Setup (Ubuntu VM)

```bash
sudo apt update
sudo apt install -y mininet openvswitch-switch nmap python3-pip git
git clone https://github.com/kayJmill/cyb334final.git cyb334final
cd cyb334final
```

The Claude API path also needs `pip install anthropic`. Already cloned? Run `git pull` at the start of every session.

## Running the demo

Always run from the project root. Start with clean logs:

```bash
rm -f logs/*.jsonl logs/*.txt logs/simulated_blocklist.json
```

**Terminal 1: start the lab**

```bash
sudo python3 network/topology.py
```

At the `mininet>` prompt, start the web server on h2 (redo this every time the lab restarts):

```
mininet> h2 mkdir -p /tmp/h2web
mininet> h2 echo "Hello from Host 2" > /tmp/h2web/index.html
mininet> h2 python3 -m http.server 80 --directory /tmp/h2web > /tmp/h2.log 2>&1 &
mininet> h1 python3 network/health_check.py
```

Expected: `HTTP check passed: Hello from Host 2`. If startup fails with
`RTNETLINK answers: File exists`, run `sudo mn -c`. Leave the lab with `exit`.

**Terminal 2: start Snort on h1's link** with the tuned rules. Wait for it to say it is commencing packet processing:

```bash
sudo ./snort/run_snort.sh snort/lab_detect.rules
```

**Terminal 3: run the pipeline with Claude** (needs an API key, see below):

```bash
export ANTHROPIC_API_KEY=sk-ant-...      # never commit this
sudo env ANTHROPIC_API_KEY="$ANTHROPIC_API_KEY" PYTHONPATH="$HOME/.local/lib/python3.14/site-packages" python3 main.py --llm
```

Setup notes for Claude mode:

- It needs `pip install anthropic`. If that puts the package in your user folder, `sudo` cannot see it, so keep the `PYTHONPATH` part (match your Python version).
- `sudo -E` is ignored on some setups, so the key is passed with `env`.
- Expect about 75 seconds. The top line says `mode: LLM (Claude)`, the attack lines start with the model name, and the monitor line says `engine=llm`.

Read the result with `cat logs/timeline.txt` and `cat logs/monitor_findings.jsonl`.

**No API key? Run the rule-based version** (same pipeline, no Claude):

```bash
sudo python3 main.py
```

Useful flags: `--llm` (use Claude), `--skip-attack` (no scans), `--sample-alerts` (use sample alerts instead of
Snort), `--target`, `--max-steps`. Safe backup if the lab fails:

```bash
python3 main.py --skip-attack --sample-alerts
```

## Tests

```bash
for f in tests/test_*.py; do echo "== $f"; python3 $f | tail -1; done
python3 -m pytest test_response_agent.py -q -p no:typeguard
```

## Status

| Component | State |
|---|---|
| Mininet topology, approved scan interface | Done, verified on the real lab |
| Shared schemas, logger, `main.py` | Done |
| Attack agent (P1) | Done. Rule-based and Claude paths both run live |
| Snort rules | `snort/lab_detect.rules` live-tested: detects all 3 scan types; normal HTTP gives 0 alerts (baseline `rules_v1.rules`: 2 of 3 types, 1 false positive) |
| Monitoring agent (`monitor_agent.py`) | Done. Rule-based and Claude analyst paths both run live, guardrails tested offline |
| Response agent (P3) | Done. Rule-based and Claude paths both run live |
| Full pipeline with Claude (`--llm`) | Run live end to end |

## Git workflow

- `git pull` before you start, then `git add`, `git commit`, `git push` when done.
- Only edit your own files. Ask the file's owner before changing someone else's.
