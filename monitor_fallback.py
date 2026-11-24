"""
monitor_fallback.py - turns Snort's JSON alert file into shared-format alerts (P4 fallback).

Same contract as P2's planned monitor_agent:   get_new_alerts(since=None) -> list[dict]
main.py uses monitor_agent.py if it exists and works, otherwise this file.

Snort writes ONE line per PACKET (a 100-port scan = 100 lines). This module:
  * ignores anything that is not IPv4 (the VM emits IPv6 router chatter)
  * classifies each line (rule sid, or keywords in the rule message)
  * groups lines into ONE alert per activity (per source; per target for port/service scans)
  * fills in targets, ports, event_count, first_seen, last_seen, severity, summary
Input file: snort/logs/alert_json.txt  (override with env SNORT_ALERT_FILE)
"""
import ipaddress
import json
import os
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# Rule sids from snort/lab_detect.rules and snort/rules_v1.rules
SID_TYPES = {1000201: "ping_sweep", 1000202: "port_scan", 1000203: "service_scan"}
BASE_SEVERITY = {"ping_sweep": "low", "port_scan": "medium", "service_scan": "medium",
                 "icmp_echo": "low", "unknown": "low"}
PRIORITY_SEVERITY = {1: "high", 2: "medium", 3: "low"}     # Snort: 1 = most severe
BUMP = {"low": "medium", "medium": "high", "high": "high"}
BUMP_AT = 50                                               # packets in one activity


def alert_file():
    return Path(os.environ.get("SNORT_ALERT_FILE", ROOT / "snort" / "logs" / "alert_json.txt"))


def parse_snort_time(text):
    """'11/18-22:46:23.068692' (local time, no year) -> timezone-aware UTC datetime."""
    year = datetime.now().year
    for fmt in ("%Y/%m/%d-%H:%M:%S.%f", "%Y/%m/%d-%H:%M:%S"):
        try:
            return datetime.strptime(f"{year}/{text}", fmt).astimezone(timezone.utc)
        except ValueError:
            continue
    raise ValueError(f"unrecognized Snort timestamp: {text!r}")


def _is_ipv4(value):
    try:
        ipaddress.IPv4Address(value)
        return True
    except (ValueError, TypeError):
        return False


def classify(record):
    sid = record.get("sid")
    if sid in SID_TYPES:
        return SID_TYPES[sid]
    msg = str(record.get("msg", "")).lower()
    if "sweep" in msg:
        return "ping_sweep"
    if "service" in msg or "probe" in msg:
        return "service_scan"
    if "scan" in msg:
        return "port_scan"
    return "unknown"


def _read(path, since_dt):
    events = []
    if not path.exists():
        return events
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                rec = json.loads(line)
                src, dst = rec["src_addr"], rec["dst_addr"]
                when = parse_snort_time(rec["timestamp"])
            except (ValueError, KeyError, TypeError):
                continue                                   # damaged or unexpected line
            if not (_is_ipv4(src) and _is_ipv4(dst)):
                continue                                   # IPv6 noise
            if since_dt and when < since_dt:
                continue
            events.append((when, rec))
    events.sort(key=lambda e: e[0])
    return events


def _iso(dt):
    return dt.isoformat(timespec="seconds")


def get_new_alerts(since=None, path=None):
    """Return shared-format alerts built from the Snort JSON file.

    since: ISO-8601 timestamp; only Snort lines at or after it are used.
    """
    since_dt = datetime.fromisoformat(since) if since else None
    groups = {}
    for when, rec in _read(Path(path) if path else alert_file(), since_dt):
        kind = classify(rec)
        key = (rec["src_addr"], kind, None if kind == "ping_sweep" else rec["dst_addr"])
        groups.setdefault(key, []).append((when, rec))

    alerts = []
    for (src, kind, _dst), items in groups.items():
        times = [w for w, _ in items]
        recs = [r for _, r in items]
        targets = sorted({r["dst_addr"] for r in recs}, key=ipaddress.IPv4Address)
        ports = sorted({r["dst_port"] for r in recs if isinstance(r.get("dst_port"), int)})
        count = len(recs)
        proto = str(recs[0].get("proto", "")).upper() or None
        prios = [p for p in (r.get("priority") for r in recs) if p in PRIORITY_SEVERITY]
        severity = PRIORITY_SEVERITY[min(prios)] if prios else BASE_SEVERITY[kind]

        if kind == "ping_sweep" and len(targets) < 2:      # one host pinged repeatedly is not a sweep
            kind, severity = "icmp_echo", "low"
            summary = f"{src} sent {count} ICMP echo requests to {targets[0]} (single host, not a sweep)."
        elif kind == "ping_sweep":
            summary = f"{src} sent ICMP echo requests to {len(targets)} hosts ({count} packets)."
        elif kind == "port_scan":
            summary = (f"{src} sent {count} TCP SYN packets to {targets[0]} across {len(ports)} ports "
                       f"({', '.join(map(str, ports[:8]))}{'...' if len(ports) > 8 else ''}).")
        elif kind == "service_scan":
            summary = f"{src} sent {count} nmap service-probe packets to {targets[0]} (ports {ports})."
        else:
            summary = f"{src}: {recs[0].get('msg', 'unclassified Snort alert')} ({count} packets)."
        if count >= BUMP_AT:
            severity = BUMP[severity]

        alert = {
            "alert_id": f"snort-{int(times[0].timestamp())}-{len(alerts) + 1}",
            "timestamp": _iso(times[-1]),
            "source_ip": src,
            "destination_ip": targets[0],
            "alert_type": kind,
            "severity": severity,
            "signature": str(recs[0].get("msg", "")),
            "protocol": proto,
            "targets": targets,
            "event_count": count,
            "first_seen": _iso(times[0]),
            "last_seen": _iso(times[-1]),
            "summary": summary,
        }
        if isinstance(recs[0].get("sid"), int):
            alert["sid"] = recs[0]["sid"]
        if ports:
            alert["ports"] = ports
        alerts.append(alert if alert["protocol"] else {k: v for k, v in alert.items() if k != "protocol"})
    alerts.sort(key=lambda a: a["first_seen"])
    return alerts
