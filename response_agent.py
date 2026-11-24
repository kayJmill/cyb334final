#!/usr/bin/env python3
"""
response_agent.py — Response Agent for the CYB 334 agentic pen-testing lab (Track A).

Pipeline position:
    Attack Agent  ->  Monitoring Agent (Snort3)  ->  [ Response Agent ]

What it does
------------
1. Accepts a structured security alert (the team's agreed JSON format).
2. Sends it to an LLM (Claude API) with tool-calling.
3. The LLM may call `get_source_history` to look at the agent's OWN prior
   decisions for that source IP. This is what makes the agent "agentic":
   a repeat offender is judged differently from a first-time event, based on
   prior output rather than a hard-coded sequence.
4. The LLM must answer by calling `submit_decision` (structured output).
5. The decision is validated against an allow-list of actions and a few
   safety guardrails. Anything invalid is downgraded to `escalate_to_human`.
6. Blocking is SIMULATED ONLY: we record the iptables rule that *would* be
   applied inside the Mininet topology, but never execute it.
7. Every decision and every tool call is logged to logs/response_decisions.jsonl.

If no ANTHROPIC_API_KEY is set (or --mock is passed), a transparent rule-based
fallback produces the same output format so the pipeline can still be demoed.
The log always records which engine made the decision.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = Path(os.environ.get("RESPONSE_LOG_DIR", BASE_DIR / "logs"))
DECISION_LOG = LOG_DIR / "response_decisions.jsonl"
BLOCKLIST_FILE = LOG_DIR / "simulated_blocklist.json"

MODEL = os.environ.get("CLAUDE_MODEL", "claude-sonnet-5-5")
MAX_AGENT_TURNS = 5

# The ONLY actions the agent is allowed to recommend.
ALLOWED_ACTIONS: dict[str, str] = {
    "log_only": "Record the event; no further action. For benign or very low-risk noise.",
    "increase_monitoring": "Flag the source for closer watching (e.g. lower alert thresholds).",
    "rate_limit_source": "Simulate throttling traffic from the source IP.",
    "simulate_block_source": "Simulate a DROP rule for the source IP inside the lab topology.",
    "escalate_to_human": "Hand the alert to a human analyst for a decision.",
}
RISK_LEVELS = ["Low", "Medium", "High", "Critical"]
INPUT_SEVERITIES = {"low", "medium", "high", "critical"}

# Every alert must contain these (team-agreed format).
REQUIRED_ALERT_FIELDS = ["source_ip", "destination_ip", "alert_type", "severity"]

# Lab network the topology uses. Blocks outside it are refused.
LAB_SUBNET = ipaddress.ip_network(os.environ.get("LAB_SUBNET", "10.0.0.0/8"))
# IPs that must never be blocked (e.g. the monitoring host or controller).
PROTECTED_IPS = {
    ip.strip() for ip in os.environ.get("PROTECTED_IPS", "").split(",") if ip.strip()
}

SYSTEM_PROMPT = f"""You are the Response Agent in an ISOLATED cybersecurity lab network \
(Mininet). You receive IDS alerts produced by Snort3 and decide on a defensive response.

Rules:
- Base your judgement ONLY on the evidence in the alert and in the source history tool. \
Do not invent facts.
- Before deciding, call get_source_history for the alert's source_ip to see whether this \
source has triggered earlier alerts and what was decided then. Repeat or escalating \
behaviour should raise the risk level.
- Finish by calling submit_decision exactly once.
- recommended_action MUST be one of: {", ".join(ALLOWED_ACTIONS)}.
  {json.dumps(ALLOWED_ACTIONS, indent=2)}
- Blocking is simulated only; nothing is applied to a real network.
- Prefer the least disruptive action that addresses the risk. Use escalate_to_human when \
the evidence is ambiguous or the impact of a mistake would be high.
- The reason must cite the specific evidence (fields, counts, history) that drove the decision."""

TOOLS = [
    {
        "name": "get_source_history",
        "description": (
            "Return this agent's previous decisions for a given source IP "
            "(most recent first): timestamps, alert types, risk levels and actions taken."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "source_ip": {"type": "string", "description": "IPv4 address to look up."}
            },
            "required": ["source_ip"],
        },
    },
    {
        "name": "submit_decision",
        "description": "Submit the final, structured response decision for this alert.",
        "input_schema": {
            "type": "object",
            "properties": {
                "classification": {
                    "type": "string",
                    "description": "Short label, e.g. 'Suspicious reconnaissance'.",
                },
                "risk_level": {"type": "string", "enum": RISK_LEVELS},
                "recommended_action": {"type": "string", "enum": list(ALLOWED_ACTIONS)},
                "reason": {
                    "type": "string",
                    "description": "One to three sentences citing the evidence used.",
                },
                "confidence": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 1,
                    "description": "Confidence in this decision, 0.0-1.0.",
                },
            },
            "required": [
                "classification",
                "risk_level",
                "recommended_action",
                "reason",
                "confidence",
            ],
        },
    },
]


# --------------------------------------------------------------------------- #
# Helpers: time, logging, history
# --------------------------------------------------------------------------- #


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def append_log(record: dict[str, Any]) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with DECISION_LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def get_source_history(source_ip: str, limit: int = 10) -> list[dict[str, Any]]:
    """Read previous decisions for source_ip from the decision log (newest first).

    If RESPONSE_HISTORY_SINCE is set (ISO timestamp, e.g. the start of the current
    pipeline run), older decisions are ignored, so each demo run starts clean
    without deleting any logs.
    """
    if not DECISION_LOG.exists():
        return []
    since = os.environ.get("RESPONSE_HISTORY_SINCE", "")
    history = []
    with DECISION_LOG.open(encoding="utf-8") as fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("alert", {}).get("source_ip") != source_ip:
                continue
            if since and str(rec.get("timestamp", "")) < since:
                continue
            dec = rec.get("decision", {})
            history.append(
                {
                    "timestamp": rec.get("timestamp"),
                    "alert_type": rec["alert"].get("alert_type"),
                    "risk_level": dec.get("risk_level"),
                    "action": dec.get("recommended_action"),
                }
            )
    return list(reversed(history))[:limit]


# --------------------------------------------------------------------------- #
# Alert validation
# --------------------------------------------------------------------------- #


class AlertError(ValueError):
    pass


def validate_alert(alert: Any) -> dict[str, Any]:
    """Check the incoming alert matches the team format. Returns a normalised copy."""
    if not isinstance(alert, dict):
        raise AlertError("Alert must be a JSON object.")
    missing = [f for f in REQUIRED_ALERT_FIELDS if f not in alert]
    if missing:
        raise AlertError(f"Alert missing required field(s): {', '.join(missing)}")
    for field in ("source_ip", "destination_ip"):
        try:
            ipaddress.ip_address(alert[field])
        except ValueError as exc:
            raise AlertError(f"{field} is not a valid IP address: {alert[field]!r}") from exc
    sev = str(alert["severity"]).lower()
    if sev not in INPUT_SEVERITIES:
        raise AlertError(f"severity must be one of {sorted(INPUT_SEVERITIES)}, got {alert['severity']!r}")
    clean = dict(alert)
    clean["severity"] = sev
    clean.setdefault("alert_id", str(uuid.uuid4())[:8])
    return clean


# --------------------------------------------------------------------------- #
# Decision validation + guardrails
# --------------------------------------------------------------------------- #


def validate_decision(decision: Any, alert: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """
    Validate the LLM's decision against the allow-list and safety guardrails.
    Returns (final_decision, problems). If anything is wrong, the action is
    downgraded to escalate_to_human and the problems are recorded.
    """
    problems: list[str] = []
    if not isinstance(decision, dict):
        decision = {}
        problems.append("Decision was not a JSON object.")

    final = {
        "classification": str(decision.get("classification") or "Unclassified"),
        "risk_level": decision.get("risk_level"),
        "recommended_action": decision.get("recommended_action"),
        "reason": str(decision.get("reason") or ""),
        "confidence": decision.get("confidence"),
    }

    if final["recommended_action"] not in ALLOWED_ACTIONS:
        problems.append(f"Action {final['recommended_action']!r} is not in the allowed list.")
    if final["risk_level"] not in RISK_LEVELS:
        problems.append(f"Risk level {final['risk_level']!r} is not valid.")
        final["risk_level"] = "Medium"
    if not final["reason"].strip():
        problems.append("Decision has no reason; it would not be explainable.")
    try:
        final["confidence"] = float(final["confidence"])
        if not 0 <= final["confidence"] <= 1:
            raise ValueError
    except (TypeError, ValueError):
        problems.append(f"Confidence {decision.get('confidence')!r} is not a number in 0-1.")
        final["confidence"] = 0.0

    # Guardrails for (simulated) blocking.
    if final["recommended_action"] == "simulate_block_source":
        src = alert["source_ip"]
        if src in PROTECTED_IPS:
            problems.append(f"Source {src} is on the protected list and may not be blocked.")
        elif ipaddress.ip_address(src) not in LAB_SUBNET:
            problems.append(f"Source {src} is outside the lab subnet {LAB_SUBNET}; refusing to block.")
        if final["risk_level"] == "Low":
            problems.append("Blocking a Low-risk alert is disproportionate.")

    if problems:
        final["original_action"] = final["recommended_action"]
        final["recommended_action"] = "escalate_to_human"
    return final, problems


# --------------------------------------------------------------------------- #
# Simulated response
# --------------------------------------------------------------------------- #


def simulate_response(decision: dict[str, Any], alert: dict[str, Any],
                      approver: Callable[[dict[str, Any]], bool] | None = None) -> dict[str, Any]:
    """
    Describe (never execute) what the response would do in the lab.
    `approver`: optional function asked before a block is recorded (human in the loop).
    """
    action = decision["recommended_action"]
    src = alert["source_ip"]
    result: dict[str, Any] = {"action": action, "executed": False, "note": "Simulation only."}

    if action == "simulate_block_source":
        result["would_run"] = f"iptables -A INPUT -s {src} -j DROP"
        approve = approver(alert) if approver else None
        if approve is False:
            result["status"] = "rejected_by_human"
            return result
        result["status"] = "approved_by_human" if approve else "simulated"
        blocklist = []
        if BLOCKLIST_FILE.exists():
            try:
                blocklist = json.loads(BLOCKLIST_FILE.read_text())
            except json.JSONDecodeError:
                blocklist = []
        if not any(b["ip"] == src for b in blocklist):
            blocklist.append({"ip": src, "added": now_iso(), "alert_id": alert["alert_id"]})
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            BLOCKLIST_FILE.write_text(json.dumps(blocklist, indent=2))
    elif action == "rate_limit_source":
        result["would_run"] = (
            f"iptables -A INPUT -s {src} -m limit --limit 10/min -j ACCEPT && "
            f"iptables -A INPUT -s {src} -j DROP"
        )
        result["status"] = "simulated"
    elif action == "increase_monitoring":
        result["status"] = "simulated"
        result["detail"] = f"Source {src} added to watch list."
    elif action == "escalate_to_human":
        result["status"] = "awaiting_analyst"
    else:
        result["status"] = "logged"
    return result


# --------------------------------------------------------------------------- #
# Decision engines
# --------------------------------------------------------------------------- #


def decide_with_llm(alert: dict[str, Any], client: Any) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """
    Run the tool-calling loop with Claude. Returns (raw_decision or None, tool_call_log).
    """
    tool_calls: list[dict[str, Any]] = []
    messages: list[dict[str, Any]] = [
        {
            "role": "user",
            "content": "New IDS alert to evaluate:\n" + json.dumps(alert, indent=2),
        }
    ]
    nudged = False

    for _turn in range(MAX_AGENT_TURNS):
        resp = client.messages.create(
            model=MODEL,
            max_tokens=1024,
            system=SYSTEM_PROMPT,
            tools=TOOLS,
            messages=messages,
        )
        messages.append({"role": "assistant", "content": resp.content})

        tool_results = []
        for block in resp.content:
            if getattr(block, "type", None) != "tool_use":
                continue
            tool_calls.append({"tool": block.name, "input": block.input, "timestamp": now_iso()})
            if block.name == "submit_decision":
                return dict(block.input), tool_calls
            if block.name == "get_source_history":
                ip = block.input.get("source_ip", alert["source_ip"])
                output = get_source_history(ip)
                tool_calls[-1]["output"] = output
                content = json.dumps(output) if output else "No previous alerts from this source."
            else:
                content = f"Unknown tool {block.name!r}."
            tool_results.append({"type": "tool_result", "tool_use_id": block.id, "content": content})

        if tool_results:
            messages.append({"role": "user", "content": tool_results})
        elif not nudged:
            messages.append(
                {"role": "user", "content": "Please call submit_decision with your final decision."}
            )
            nudged = True
        else:
            break
    return None, tool_calls


def decide_with_rules(alert: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """
    Transparent rule-based fallback (used with --mock or when no API key/API error).
    Mirrors the LLM output format and also consults source history.
    """
    history = get_source_history(alert["source_ip"])
    tool_calls = [{"tool": "get_source_history", "input": {"source_ip": alert["source_ip"]},
                   "output": history, "timestamp": now_iso()}]
    sev = alert["severity"]
    prior = len(history)
    atype = str(alert.get("alert_type", "")).lower()

    base = {"low": 0, "medium": 1, "high": 2, "critical": 3}[sev]
    level = min(3, base + (1 if prior >= 2 else 0) + (1 if prior >= 5 else 0))
    risk = RISK_LEVELS[level]
    action = ["log_only", "increase_monitoring", "simulate_block_source", "escalate_to_human"][level]
    if level == 2 and prior == 0:
        action = "rate_limit_source"

    if "scan" in atype or "recon" in atype or "sweep" in atype:
        classification = "Suspicious reconnaissance"
    elif "brute" in atype or "login" in atype:
        classification = "Credential attack"
    elif "flood" in atype or "dos" in atype:
        classification = "Denial-of-service attempt"
    else:
        classification = f"IDS alert: {alert.get('alert_type')}"

    reason = (
        f"Rule-based: IDS severity '{sev}' for '{alert.get('alert_type')}' from {alert['source_ip']}; "
        f"{prior} earlier alert(s) from this source in the decision log."
    )
    decision = {"classification": classification, "risk_level": risk,
                "recommended_action": action, "reason": reason, "confidence": 0.6}
    return decision, tool_calls


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #


def make_client() -> Any | None:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        return None
    try:
        import anthropic
    except ImportError:
        return None
    return anthropic.Anthropic()


def respond_to_alert(
    alert: Any,
    client: Any | None = None,
    use_llm: bool = True,
    approver: Callable[[dict[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    """
    Main function: accept one alert, produce an explainable, validated, logged decision.

    alert           dict in the team format (see sample_alerts/)
    client          an anthropic.Anthropic() client; created from env if None
    use_llm         False forces the rule-based engine
    approver        optional callback asked before any simulated block is recorded
    """
    alert = validate_alert(alert)
    engine = "rule-based"
    engine_note = None

    raw, tool_calls = None, []
    if use_llm:
        client = client or make_client()
        if client is None:
            engine_note = "No ANTHROPIC_API_KEY set; used rule-based fallback."
        else:
            try:
                raw, tool_calls = decide_with_llm(alert, client)
                engine = f"llm:{MODEL}"
                if raw is None:
                    engine_note = "LLM did not submit a decision."
            except Exception as exc:  # network/API failure -> keep pipeline running
                engine_note = f"LLM call failed ({type(exc).__name__}: {exc}); used rule-based fallback."
                raw, tool_calls = None, []
                engine = "rule-based"

    if raw is None and engine == "rule-based":
        raw, tool_calls = decide_with_rules(alert)

    decision, problems = validate_decision(raw, alert)
    simulated = simulate_response(decision, alert, approver)

    record = {
        "timestamp": now_iso(),
        "alert_id": alert["alert_id"],
        "engine": engine,
        "engine_note": engine_note,
        "alert": alert,
        "tool_calls": tool_calls,
        "raw_decision": raw,
        "validation_problems": problems,
        "decision": decision,
        "simulated_response": simulated,
    }
    append_log(record)
    return record


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def load_alerts(path: str) -> list[dict[str, Any]]:
    """Load alerts from a .json file (object or list), a .jsonl file, a directory, or '-' (stdin)."""
    if path == "-":
        text = sys.stdin.read()
        return _parse_alert_text(text)
    p = Path(path)
    if p.is_dir():
        alerts = []
        for f in sorted(f for f in p.iterdir() if f.suffix in (".json", ".jsonl")):
            alerts.extend(_parse_alert_text(f.read_text()))
        return alerts
    return _parse_alert_text(p.read_text())


def _parse_alert_text(text: str) -> list[dict[str, Any]]:
    text = text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def ask_approval(alert: dict[str, Any]) -> bool:
    print(f"\n[APPROVAL] Agent proposes SIMULATED block of {alert['source_ip']} "
          f"(alert {alert['alert_id']}: {alert['alert_type']}).")
    return input("Approve? [y/N] ").strip().lower() == "y"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CYB 334 Response Agent")
    ap.add_argument("alerts", help="Alert file (.json/.jsonl), a directory of them, or '-' for stdin")
    ap.add_argument("--mock", action="store_true", help="Use the rule-based engine (no API calls)")
    ap.add_argument("--require-approval", action="store_true",
                    help="Ask a human before recording any simulated block")
    ap.add_argument("--quiet", action="store_true", help="Print only the final decision JSON")
    args = ap.parse_args(argv)

    try:
        alerts = load_alerts(args.alerts)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Could not read alerts: {exc}", file=sys.stderr)
        return 2

    exit_code = 0
    for alert in alerts:
        try:
            record = respond_to_alert(
                alert,
                use_llm=not args.mock,
                approver=ask_approval if args.require_approval else None,
            )
        except AlertError as exc:
            print(f"Rejected alert {alert!r}: {exc}", file=sys.stderr)
            exit_code = 1
            continue

        out = {"alert_id": record["alert_id"], **record["decision"],
               "simulated_response": record["simulated_response"], "engine": record["engine"]}
        if not args.quiet:
            print(f"\n=== Alert {record['alert_id']}: {record['alert']['alert_type']} "
                  f"from {record['alert']['source_ip']} ===")
            if record["engine_note"]:
                print(f"note: {record['engine_note']}")
            for tc in record["tool_calls"]:
                print(f"tool call: {tc['tool']}({json.dumps(tc['input'])})")
            if record["validation_problems"]:
                print("validation: " + "; ".join(record["validation_problems"]))
        print(json.dumps(out, indent=2))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
