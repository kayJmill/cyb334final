#!/usr/bin/env python3
"""
main.py - runs the whole pipeline:  Attack -> Monitor -> Response   (P4)

    python3 main.py --skip-attack --sample-alerts   # no lab, no Snort: test the plumbing
    sudo python3 main.py                            # real scans + Snort alerts, scripted (no LLM)
    sudo env ANTHROPIC_API_KEY="$ANTHROPIC_API_KEY" python3 main.py --llm   # let Claude decide

Needs the Mininet lab running (network/topology.py) for the attack stage.
The MONITOR stage is a PLACEHOLDER until P2's agent exists. Contract for P2:
    monitor_agent.get_new_alerts() -> list of alert dicts in the shared/schemas.py format
Until then it feeds shared/sample_alerts.json to the Response Agent.
"""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
# Agents may live in subfolders (e.g. attack_agent/attack_agent.py): make them importable.
for _name in ("attack_agent", "response_agent", "monitor_agent"):
    if (ROOT / _name / f"{_name}.py").exists():
        sys.path.insert(0, str(ROOT / _name))
sys.path[:0] = [str(ROOT), str(ROOT / "shared")]
# Every log goes to <repo>/logs (agents default to the folder their own file is in).
for _var in ("PIPELINE_LOG_DIR", "ATTACK_LOG_DIR", "RESPONSE_LOG_DIR"):
    os.environ.setdefault(_var, str(ROOT / "logs"))
# Lab defaults, read by attack_agent at import time (an exported value still wins).
os.environ.setdefault("ATTACK_SELF_IP", "10.0.0.1")     # never scan the attacker itself
os.environ.setdefault("ATTACK_ENABLE_SCAPY", "0")       # Scapy tools stay off in the lab
import logger  # noqa: E402

SAMPLE_ALERTS = ROOT / "shared" / "sample_alerts.json"


def stage_attack(target, use_llm, max_steps):
    import attack_agent
    from attack_agent import run_attack
    from network.mininet_interface import agent_nmap_runner
    print(f"[main] attack agent file: {attack_agent.__file__}")
    logger.log_event("main", "stage_start", {"stage": "attack", "target": target})
    report = run_attack(target, use_llm=use_llm, max_steps=max_steps,
                        runner=agent_nmap_runner, verbose=True)
    logger.log_event("main", "stage_end", {"stage": "attack", "steps_run": report["steps_run"],
                                           "engine": report["engine"]})
    return report


def stage_monitor(since=None, force_samples=False):
    """Alerts for the response stage. Order: monitor_agent.py (P2) -> monitor_fallback.py (Snort JSON) -> samples.
    Contract: get_new_alerts(since=None) -> list of alert dicts in the shared/schemas.py format."""
    logger.log_event("main", "stage_start", {"stage": "monitor"})
    alerts, source = None, None
    if not force_samples:
        for name in ("monitor_agent", "monitor_fallback"):
            try:
                fn = __import__(name).get_new_alerts
            except (ImportError, AttributeError) as exc:
                if not isinstance(exc, ModuleNotFoundError) or exc.name != name:
                    print(f"[main] could not use {name}: {exc}", file=sys.stderr)
                continue
            try:
                try:
                    alerts = fn(since=since)
                except TypeError:
                    alerts = fn()
            except Exception as exc:
                print(f"[main] {name} failed: {type(exc).__name__}: {exc}", file=sys.stderr)
                logger.log_event("main", "stage_error", {"stage": "monitor", "source": name, "error": str(exc)})
                continue
            source = name
            break
    if alerts is None:
        alerts, source = json.loads(SAMPLE_ALERTS.read_text()), "PLACEHOLDER sample_alerts.json"
    elif not alerts:
        print(f"[main] {source} found no alerts. Was Snort running during the scans?", file=sys.stderr)
    import schemas
    good = []
    for a in alerts:
        errors = schemas.validate_alert(a)
        if errors:
            logger.log_event("main", "alert_rejected", {"alert_id": a.get("alert_id"), "errors": errors})
        else:
            good.append(a)
    print(f"[monitor] source={source}: {len(good)} alert(s)")
    if source == "monitor_agent":
        try:
            import monitor_agent
            print(f"[monitor] engine={monitor_agent.LAST_RUN['engine']}", *monitor_agent.LAST_RUN["notes"], sep="  ")
        except Exception:
            pass
    logger.log_event("main", "stage_end", {"stage": "monitor", "source": source,
                                           "alerts": len(good), "rejected": len(alerts) - len(good)})
    return good


def stage_response(alerts, use_llm):
    import response_agent
    from response_agent import respond_to_alert
    print(f"[main] response agent file: {response_agent.__file__}")
    logger.log_event("main", "stage_start", {"stage": "response", "alerts": len(alerts)})
    results = []
    for alert in alerts:
        logger.log_event("main", "handoff", {"to": "response_agent", "alert_id": alert.get("alert_id")})
        record = respond_to_alert(alert, use_llm=use_llm)
        d = record["decision"]
        print(f"[response] {record['alert_id']}: {d['risk_level']} -> {d['recommended_action']} ({record['engine']})")
        results.append(record)
    logger.log_event("main", "stage_end", {"stage": "response", "decisions": len(results)})
    return results


def main(argv=None):
    ap = argparse.ArgumentParser(description="CYB 334 pipeline: attack -> monitor -> response")
    ap.add_argument("--target", default="10.0.0.0/24", help="lab host or subnet to scan")
    ap.add_argument("--llm", action="store_true", help="let Claude decide (needs ANTHROPIC_API_KEY); default is scripted")
    ap.add_argument("--mock", action="store_true", help="(kept for compatibility) scripted, no LLM; this is the default")
    ap.add_argument("--sample-alerts", action="store_true", help="use shared/sample_alerts.json instead of Snort")
    ap.add_argument("--all-alerts", action="store_true", help="read ALL alerts in the Snort file, not just ones after this run started (use after stopping Snort)")
    ap.add_argument("--skip-attack", action="store_true", help="skip scans (no lab needed)")
    ap.add_argument("--max-steps", type=int, default=None, help="limit on scan runs")
    args = ap.parse_args(argv)
    use_llm = args.llm and not args.mock
    os.environ["MONITOR_USE_LLM"] = "1" if use_llm else "0"      # monitor_agent adds its Claude analyst only with --llm
    print(f"[main] mode: {'LLM (Claude)' if use_llm else 'scripted (no LLM, no API key needed)'}")

    started = logger.now_iso()
    logger.log_event("main", "pipeline_start", {"target": args.target, "llm": use_llm,
                                                "skip_attack": args.skip_attack})
    if not args.skip_attack:
        try:
            stage_attack(args.target, use_llm, args.max_steps)
        except Exception as exc:                       # keep going so the demo can still show later stages
            print(f"[main] attack stage failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            logger.log_event("main", "stage_error", {"stage": "attack", "error": f"{type(exc).__name__}: {exc}"})
    alerts = stage_monitor(since=None if args.all_alerts else started, force_samples=args.sample_alerts)
    stage_response(alerts, use_llm)
    logger.log_event("main", "pipeline_end", {})

    timeline = logger.build_timeline(since=started)
    print(f"\n=== Timeline ({len(timeline)} events) ===")
    for e in timeline:
        print(f"{e['timestamp'][11:19]}  [{e['agent']:<8}] {e['event']:<14} {e['summary']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
