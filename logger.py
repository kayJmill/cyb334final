"""
logger.py - central log for the whole pipeline (P4).

The agents keep writing their own detailed logs (unchanged):
    logs/attack_log.jsonl          P1  every AI decision, command, result
    logs/response_decisions.jsonl  P3  every alert, tool call, decision
This module adds:
    log_event(...)      main.py records pipeline-level events (stages, handoffs, errors)
    build_timeline()    merges all three logs into ONE time-ordered timeline
                        (logs/timeline.jsonl + logs/timeline.txt) for the demo and report.

Log folders follow the same env vars the agents use (ATTACK_LOG_DIR, RESPONSE_LOG_DIR);
PIPELINE_LOG_DIR is for this module. All default to <repo>/logs.
"""
import json
import os
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _dir(env_name):
    return Path(os.environ.get(env_name, ROOT / "logs"))


def now_iso():
    """Same format the agents use, so timestamps sort together."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log_event(agent, event, detail=None):
    """Append one pipeline event to logs/pipeline_log.jsonl and return it."""
    record = {"timestamp": now_iso(), "agent": agent, "event": event, "detail": detail or {}}
    d = _dir("PIPELINE_LOG_DIR")
    d.mkdir(parents=True, exist_ok=True)
    with (d / "pipeline_log.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, default=str) + "\n")
    return record


def _read_jsonl(path):
    """Yield parsed records, skipping blank or damaged lines."""
    if not path.exists():
        return
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict):
                yield rec


def _summarize_attack(r):
    ev = r.get("event")
    if ev == "step":
        d = r.get("ai_decision") or {}
        target = (d.get("input") or {}).get("target")
        text = f"{str(r.get('status', '?')).upper()} {d.get('tool')}({target}) by {r.get('engine')}"
        if d.get("reasoning"):
            text += f" - {d['reasoning']}"
        if r.get("problem"):
            text += f" [{r['problem']}]"
        return ev, text
    if ev == "run_start":
        return ev, f"attack run started on {r.get('target')} using {r.get('engine')}"
    if ev == "run_end":
        return ev, f"attack run ended: {r.get('steps_run')} scans - {r.get('summary')}"
    if ev == "ai_finish":
        return ev, "attack agent called finish"
    if ev == "ai_text":
        return ev, str(r.get("text", ""))[:160]
    if ev == "engine_fallback":
        return ev, str(r.get("note", ""))
    return str(ev), ""


def _summarize_response(r):
    alert, decision = r.get("alert") or {}, r.get("decision") or {}
    text = (f"alert {r.get('alert_id')} ({alert.get('alert_type')} from {alert.get('source_ip')}): "
            f"{decision.get('risk_level')} -> {decision.get('recommended_action')} "
            f"[{r.get('engine')}, {len(r.get('tool_calls') or [])} tool calls]")
    return "decision", text


def _summarize_pipeline(r):
    detail = r.get("detail") or {}
    return str(r.get("event")), ", ".join(f"{k}={v}" for k, v in detail.items())


def build_timeline(since=None, write=True):
    """Merge pipeline + attack + response logs into one time-ordered list of entries.

    since: ISO timestamp; only entries at or after it are kept (e.g. the start of this run).
    Each entry: {timestamp, agent, event, summary, source}.
    """
    sources = [
        ("pipeline", _dir("PIPELINE_LOG_DIR") / "pipeline_log.jsonl", _summarize_pipeline, 0),
        ("attack", _dir("ATTACK_LOG_DIR") / "attack_log.jsonl", _summarize_attack, 1),
        ("response", _dir("RESPONSE_LOG_DIR") / "response_decisions.jsonl", _summarize_response, 2),
    ]
    rows = []
    for agent, path, summarize, priority in sources:
        for n, rec in enumerate(_read_jsonl(path)):
            ts = rec.get("timestamp")
            if not isinstance(ts, str) or (since and ts < since):
                continue
            event, summary = summarize(rec)
            display_agent = rec.get("agent", agent) if agent == "pipeline" else agent
            rows.append(((ts, priority, n), {"timestamp": ts, "agent": display_agent,
                                             "event": event, "summary": summary, "source": agent}))
    rows.sort(key=lambda x: x[0])
    timeline = [entry for _key, entry in rows]
    if write:
        out = _dir("PIPELINE_LOG_DIR")
        out.mkdir(parents=True, exist_ok=True)
        with (out / "timeline.jsonl").open("w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(e) + "\n" for e in timeline)
        with (out / "timeline.txt").open("w", encoding="utf-8") as fh:
            fh.writelines(f"{e['timestamp']}  [{e['agent']:<8}] {e['event']:<14} {e['summary']}\n"
                          for e in timeline)
    return timeline
