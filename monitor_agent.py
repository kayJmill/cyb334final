"""
monitor_agent.py - Monitoring Agent: Snort alerts -> shared-format findings.

Contract (what main.py calls):   get_new_alerts(since=None) -> list[dict]   (shared/schemas.py alert format)

Two layers:
  1. RULES (always on): monitor_fallback.py reads Snort's JSON alert file and groups the one-line-per-packet
     alerts into ONE alert per activity (ping sweep / port scan / service scan), with severity from Snort priority.
  2. CLAUDE ANALYST (optional): only when MONITOR_USE_LLM=1 (main.py --llm sets it) and ANTHROPIC_API_KEY is set.
     Claude sees the grouped alerts and has two tools:
        get_host_context(ip)   other activity in this batch from/to that IP + earlier findings
        submit_findings(...)   one finding per alert: summary, campaign, needs_human_review, severity
     Claude can explain and link activity (e.g. sweep -> port scan -> service scan = one recon campaign).
     It cannot create alerts or take actions. Guardrails (all checked in code, see merge_findings):
        * only alert_ids that exist in the Snort data are accepted
        * severity may be RAISED by at most one level, never lowered below the rule-based severity
        * a summary may only mention IPs that appear in that alert's own data
        * anything invalid is dropped and the rule-based alert is kept; the problem is logged
     No key, API error, or bad answer -> the rule-based alerts are returned unchanged.

Extra (optional) fields added to an alert by the Claude analyst:
     campaign (str), needs_human_review (bool), analyst_note (str), monitor_engine ("rules" | "llm")

Every run is logged through logger.log_event (logs/pipeline_log.jsonl, shown in logs/timeline.txt) and each
final finding is appended to logs/monitor_findings.jsonl (used by get_host_context as history).
"""
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import monitor_fallback as rules

ROOT = Path(__file__).resolve().parent
MODEL = os.environ.get("CLAUDE_MODEL", "claude-sonnet-5-5")
MAX_TURNS = 4
SEVERITIES = ("low", "medium", "high", "critical")
RANK = {s: i for i, s in enumerate(SEVERITIES)}
MAX_RAISE = 1                       # Claude may raise severity by at most this many levels
LAST_RUN = {"engine": None, "notes": []}      # inspected by tests / main.py

SYSTEM_PROMPT = """You are the monitoring analyst in an isolated lab IDS pipeline (Mininet, Snort 3).
You receive alerts that code has already grouped from Snort's output. For each alert, write a finding.
Rules:
- Use ONLY facts in the alerts and in get_host_context results. Never invent IPs, ports or events.
- Call get_host_context for a source IP when you want to see related activity.
- If the same source does a sweep, then port scans, then service scans, name it ONE campaign
  (for example "recon campaign from 10.0.0.1"); otherwise leave campaign empty.
- Set needs_human_review true ONLY for activity that is escalating or large: a port or service scan that follows
  a ping sweep from the same source, a scan with hundreds of events, or a pattern you cannot explain from the data.
  Isolated, small or routine alerts (a single ping sweep, a one-packet probe) get false. Most alerts should be false;
  a flag that is always on carries no information.
- You may raise a severity by one level only with a reason in reasoning. Never lower it.
- Keep summary under 250 characters. You can only submit findings; you cannot block or change anything.
Finish by calling submit_findings once, with one entry for every alert_id you were given."""

TOOLS = [
    {
        "name": "get_host_context",
        "description": "Other alerts in this batch involving an IP (as source or destination), plus that IP's earlier findings.",
        "input_schema": {"type": "object", "properties": {"ip": {"type": "string"}}, "required": ["ip"]},
    },
    {
        "name": "submit_findings",
        "description": "Submit the final findings, one per alert_id. Call once.",
        "input_schema": {
            "type": "object",
            "properties": {
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "alert_id": {"type": "string"},
                            "severity": {"type": "string", "enum": list(SEVERITIES)},
                            "summary": {"type": "string"},
                            "campaign": {"type": "string"},
                            "needs_human_review": {"type": "boolean"},
                            "reasoning": {"type": "string"},
                        },
                        "required": ["alert_id", "severity", "summary", "needs_human_review", "reasoning"],
                    },
                }
            },
            "required": ["findings"],
        },
    },
]


# --------------------------------------------------------------------------- logging / history
def _log_dir():
    return Path(os.environ.get("MONITOR_LOG_DIR", ROOT / "logs"))


def _log(event, detail=None):
    try:
        import logger
        logger.log_event("monitor", event, detail or {})
    except Exception:
        pass                                            # logging must never break detection


def _history(ip, limit=10):
    path = _log_dir() / "monitor_findings.jsonl"
    rows = []
    if path.exists():
        for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                rec = json.loads(ln)
            except ValueError:
                continue
            if rec.get("source_ip") == ip:
                rows.append(rec)
    return rows[-limit:]


def _save_history(alerts):
    d = _log_dir()
    d.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with (d / "monitor_findings.jsonl").open("a", encoding="utf-8") as fh:
        for a in alerts:
            row = {"logged_at": now, **{k: a.get(k) for k in (
                "alert_id", "source_ip", "destination_ip", "alert_type", "severity", "event_count",
                "campaign", "needs_human_review", "monitor_engine")}}
            fh.write(json.dumps(row) + "\n")


# --------------------------------------------------------------------------- tools
def host_context(ip, batch):
    related = [{"alert_id": a["alert_id"], "alert_type": a["alert_type"], "source_ip": a["source_ip"],
                "destination_ip": a["destination_ip"], "event_count": a.get("event_count"),
                "first_seen": a.get("first_seen"), "severity": a["severity"]}
               for a in batch if ip in (a["source_ip"], a["destination_ip"]) or ip in a.get("targets", [])]
    return {"ip": ip, "alerts_in_this_batch": related, "earlier_findings": _history(ip)}


_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def _alert_ips(alert):
    return {alert["source_ip"], alert["destination_ip"], *alert.get("targets", [])}


def merge_findings(base, findings):
    """Apply Claude's findings to the rule-based alerts, enforcing every guardrail.
    Returns (merged_alerts, notes). Never raises on bad Claude output."""
    notes = []
    by_id = {a["alert_id"]: a for a in base}
    accepted = {}
    for f in findings if isinstance(findings, list) else []:
        if not isinstance(f, dict) or f.get("alert_id") not in by_id:
            notes.append(f"ignored finding for unknown alert_id {f.get('alert_id') if isinstance(f, dict) else f!r}")
            continue
        accepted[f["alert_id"]] = f

    merged = []
    for a in base:
        out = dict(a)
        out["monitor_engine"] = "rules"
        f = accepted.get(a["alert_id"])
        if f is None:
            if accepted:
                notes.append(f"no finding for {a['alert_id']}; kept rule-based alert")
            merged.append(out)
            continue

        sev = str(f.get("severity", "")).lower()
        if sev in RANK:
            base_rank = RANK[a["severity"]]
            new_rank = max(base_rank, min(RANK[sev], base_rank + MAX_RAISE))
            if RANK[sev] < base_rank:
                notes.append(f"{a['alert_id']}: refused to lower severity {a['severity']} -> {sev}")
            elif RANK[sev] > base_rank + MAX_RAISE:
                notes.append(f"{a['alert_id']}: severity raise {a['severity']} -> {sev} capped at one level")
            out["severity"] = SEVERITIES[new_rank]
        else:
            notes.append(f"{a['alert_id']}: invalid severity {f.get('severity')!r}; kept {a['severity']}")

        summary = f.get("summary")
        if isinstance(summary, str) and summary.strip():
            summary = summary.strip()[:250]
            foreign = set(_IP.findall(summary)) - _alert_ips(a)
            if foreign:
                notes.append(f"{a['alert_id']}: summary mentions IPs not in the data {sorted(foreign)}; kept rule-based summary")
            else:
                out["summary"] = summary
        campaign = f.get("campaign")
        if isinstance(campaign, str) and campaign.strip():
            camp = campaign.strip()[:120]
            if set(_IP.findall(camp)) - _alert_ips(a):
                notes.append(f"{a['alert_id']}: campaign names IPs not in the data; dropped")
            else:
                out["campaign"] = camp
        out["needs_human_review"] = bool(f.get("needs_human_review", False))
        reasoning = f.get("reasoning")
        if isinstance(reasoning, str) and reasoning.strip():
            out["analyst_note"] = reasoning.strip()[:300]
        out["monitor_engine"] = "llm"
        merged.append(out)
    return merged, notes


# --------------------------------------------------------------------------- Claude loop
def make_client():
    if not os.environ.get("ANTHROPIC_API_KEY"):
        return None
    try:
        import anthropic
    except ImportError:
        return None
    return anthropic.Anthropic()


def analyze_with_llm(base, client):
    """Run the tool-calling loop. Returns the raw findings list or None."""
    brief = [{k: a.get(k) for k in ("alert_id", "source_ip", "destination_ip", "alert_type", "severity",
                                    "event_count", "ports", "targets", "first_seen", "last_seen", "summary")
              if a.get(k) is not None} for a in base]
    messages = [{"role": "user", "content": "Alerts to analyze:\n" + json.dumps(brief, indent=2)}]
    nudged = False
    for _ in range(MAX_TURNS):
        resp = client.messages.create(model=MODEL, max_tokens=2048, system=SYSTEM_PROMPT,
                                      tools=TOOLS, messages=messages)
        messages.append({"role": "assistant", "content": resp.content})
        results = []
        for block in resp.content:
            if getattr(block, "type", None) != "tool_use":
                continue
            if block.name == "submit_findings":
                return (block.input or {}).get("findings")
            if block.name == "get_host_context":
                out = host_context(str((block.input or {}).get("ip", "")), base)
            else:
                out = {"error": f"unknown tool {block.name!r}"}
            results.append({"type": "tool_result", "tool_use_id": block.id, "content": json.dumps(out)})
        if results:
            messages.append({"role": "user", "content": results})
        elif not nudged:
            messages.append({"role": "user", "content": "Please call submit_findings now."})
            nudged = True
        else:
            break
    return None


# --------------------------------------------------------------------------- public entry point
def get_new_alerts(since=None, path=None, client=None, use_llm=None):
    """Shared-format alerts from Snort's output. since: ISO-8601 string; path: alert file override."""
    base = rules.get_new_alerts(since=since, path=path)
    for a in base:
        a["monitor_engine"] = "rules"
    LAST_RUN.update(engine="rules", notes=[])
    if use_llm is None:
        use_llm = os.environ.get("MONITOR_USE_LLM") == "1"
    _log("rules_done", {"alerts": len(base)})
    if not base or not use_llm:
        _save_history(base)
        return base

    client = client or make_client()
    if client is None:
        note = "Claude analyst requested but no ANTHROPIC_API_KEY or anthropic package; using rule-based alerts"
        LAST_RUN["notes"] = [note]
        _log("llm_skipped", {"reason": note})
        _save_history(base)
        return base
    try:
        findings = analyze_with_llm(base, client)
    except Exception as exc:                            # API down, bad key, anything: never lose the detection
        note = f"Claude analyst failed ({type(exc).__name__}: {exc}); using rule-based alerts"
        LAST_RUN["notes"] = [note]
        _log("llm_failed", {"error": f"{type(exc).__name__}: {exc}"})
        _save_history(base)
        return base
    if findings is None:
        LAST_RUN["notes"] = ["Claude did not submit findings; using rule-based alerts"]
        _log("llm_no_findings", {})
        _save_history(base)
        return base

    merged, notes = merge_findings(base, findings)
    LAST_RUN.update(engine="llm", notes=notes)
    _log("llm_done", {"alerts": len(merged), "guardrail_notes": notes,
                      "needs_review": [a["alert_id"] for a in merged if a.get("needs_human_review")]})
    _save_history(merged)
    return merged


if __name__ == "__main__":
    out = get_new_alerts()
    print(json.dumps(out, indent=2))
    print(f"[monitor_agent] {len(out)} alert(s), engine={LAST_RUN['engine']}", flush=True)
