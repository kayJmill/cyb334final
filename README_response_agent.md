# Response Agent (`response_agent.py`)

CYB 334 Final Project — Track A (Agentic Network Pen-Testing). Owner: Person 3 (Response).

```
Attack Agent ──► Monitoring Agent (Snort3) ──► Response Agent
                                                 │
                         alert JSON ─────────────┘
                                                 ├─ Claude API (tool-calling)
                                                 │    ├─ get_source_history  ← reads its own past decisions
                                                 │    └─ submit_decision     ← structured answer
                                                 ├─ validate against allowed actions + guardrails
                                                 ├─ simulate response (iptables rule shown, never run)
                                                 └─ log everything → logs/response_decisions.jsonl
```

## What it does

1. Accepts a security alert in the team format and checks it (required fields, valid IPs, valid severity).
2. Sends the alert to Claude with two tools. Claude first calls `get_source_history` to see what this agent
   decided about the same source IP before, then answers through `submit_decision`.
   **This is the "agentic" part:** a second or third alert from the same attacker is judged using the agent's
   own earlier output, not a fixed script.
3. Validates the decision: the action must be on the allow-list, the risk level must be valid, a reason must be
   given. Blocking is refused for protected IPs, IPs outside the lab subnet, and Low-risk alerts. Anything that
   fails is downgraded to `escalate_to_human`, and the problem is logged.
4. Simulates the response. For a block it records the `iptables` rule it *would* apply inside Mininet and adds
   the IP to `logs/simulated_blocklist.json`. Nothing is executed.
5. Logs the alert, every tool call, the raw LLM answer, validation problems and the final decision.

### Allowed actions

| Action | Meaning |
|---|---|
| `log_only` | Record only; benign/low-risk noise |
| `increase_monitoring` | Put the source on a watch list |
| `rate_limit_source` | Simulated throttling of the source |
| `simulate_block_source` | Simulated DROP rule for the source (lab only) |
| `escalate_to_human` | Hand to an analyst |

## Alert format (input)

Required: `source_ip`, `destination_ip`, `alert_type`, `severity` (`low|medium|high|critical`).
Optional extra fields (passed to the LLM as evidence): `timestamp`, `snort_sid`, `message`, `evidence`, `alert_id`.

```json
{
  "source_ip": "10.0.0.1",
  "destination_ip": "10.0.0.2",
  "alert_type": "Port Scan",
  "severity": "medium",
  "message": "TCP SYN scan detected: 120 ports probed in 4 seconds",
  "evidence": {"ports_probed": 120, "window_seconds": 4}
}
```

## Decision format (output)

```json
{
  "alert_id": "2a7e2581",
  "classification": "Suspicious reconnaissance",
  "risk_level": "Medium",
  "recommended_action": "increase_monitoring",
  "reason": "120 ports probed in 4 s from 10.0.0.1; no earlier alerts from this source.",
  "confidence": 0.8,
  "simulated_response": {"action": "increase_monitoring", "executed": false, "status": "simulated"},
  "engine": "llm:claude-sonnet-5-5"
}
```

## Setup

Requires Python 3.10+.

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...        # your key; do NOT commit it
```

Optional environment variables (see `.env.example`):

| Variable | Default | Purpose |
|---|---|---|
| `CLAUDE_MODEL` | `claude-sonnet-5-5` | Model used for decisions |
| `LAB_SUBNET` | `10.0.0.0/8` | Blocks outside this subnet are refused |
| `PROTECTED_IPS` | *(none)* | Comma-separated IPs never to block (e.g. IDS host) |
| `RESPONSE_LOG_DIR` | `./logs` | Where logs are written |
| `RESPONSE_HISTORY_SINCE` | *(none)* | ISO timestamp; earlier decisions are ignored when judging repeat offenders (`main.py` sets it to the run's start) |

## Running

```bash
# One alert
python3 response_agent.py sample_alerts/01_port_scan.json

# All sample alerts in order (shows history-based escalation)
python3 response_agent.py sample_alerts/

# From the Monitoring Agent through a pipe (JSON object, JSON list, or JSON Lines)
python3 monitoring_agent.py | python3 response_agent.py -

# Ask a human before any simulated block is recorded
python3 response_agent.py sample_alerts/ --require-approval

# No API key / offline: transparent rule-based engine, same output format
python3 response_agent.py sample_alerts/ --mock
```

Without `ANTHROPIC_API_KEY`, or if the API call fails, the agent automatically falls back to the rule-based
engine and says so in the output and in the log (`engine`, `engine_note`), so the live demo keeps working.

### Calling it from another agent

```python
from response_agent import respond_to_alert

record = respond_to_alert(alert_dict)          # full logged record
print(record["decision"]["recommended_action"])
```

## Tests

```bash
python3 -m pytest -v
```

The tests fake the Claude client, so they need no API key. They cover alert validation, the tool-calling loop,
history being fed back to the LLM, allow-list enforcement, protected/out-of-subnet IP guardrails, simulated (not
executed) blocking, human rejection of a block, and API-failure fallback.

Each `main.py` run only counts repeats within that run (via `RESPONSE_HISTORY_SINCE`), so old logs don't skew the demo. Standalone, you can still start clean with `rm -rf logs/`.

## Limitations

- Blocking is simulated only; no firewall rules are applied (MVP scope agreed by the team).
- Source history is per-IP from this agent's own log; it does not correlate across different source IPs.
- The rule-based fallback is deliberately simple and is not the agentic path; the log marks which engine decided.
