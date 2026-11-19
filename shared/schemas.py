"""
shared/schemas.py - JSON formats exchanged between the agents.  DRAFT v0.2

Built around response_agent.py (P3), which already defines the formats:

    P2 Monitoring Agent --ALERT--> P3 Response Agent --DECISION--> logs / P4

ALERT    one JSON object per detected activity. The four REQUIRED fields are
         exactly what response_agent.py demands. Optional fields are passed to
         the LLM as extra evidence, so the more P2 fills in, the better the
         decision explanations.
DECISION what response_agent.py returns (record["decision"]).

Validators return a list of error strings; an empty list means valid.
Standard library only.
"""
import ipaddress
from datetime import datetime

# ---- ALERT (P2 -> P3) ------------------------------------------------------
REQUIRED_ALERT_FIELDS = ("source_ip", "destination_ip", "alert_type", "severity")
SEVERITIES = ("low", "medium", "high", "critical")      # lowercase on input

# Optional evidence fields (type-checked only if present).
OPTIONAL_ALERT_FIELDS = {
    "alert_id": str,        # P3 generates one if missing
    "timestamp": str,       # ISO-8601
    "signature": str,       # Snort rule message
    "sid": int,             # Snort rule id
    "protocol": str,        # "TCP", "ICMP", ...
    "source_port": int,
    "destination_port": int,
    "ports": list,          # ports touched (for scans)
    "targets": list,        # destination IPs touched (for sweeps)
    "event_count": int,     # how many packets/alerts were aggregated
    "first_seen": str,
    "last_seen": str,
    "summary": str,         # one-line human description
}

# Suggested alert_type values. Keep the words "scan"/"sweep" in recon names:
# P3's rule-based fallback uses them to label an alert as reconnaissance.
SUGGESTED_ALERT_TYPES = ("ping_sweep", "port_scan", "service_scan")

# Suggested Snort priority -> severity mapping for P2 (Snort: 1 = most severe).
SNORT_PRIORITY_TO_SEVERITY = {1: "high", 2: "medium", 3: "low"}

# ---- DECISION (P3 output) --------------------------------------------------
RISK_LEVELS = ("Low", "Medium", "High", "Critical")     # capitalized on output
ALLOWED_ACTIONS = (
    "log_only", "increase_monitoring", "rate_limit_source",
    "simulate_block_source", "escalate_to_human",
)
DECISION_FIELDS = {
    "classification": str, "risk_level": str, "recommended_action": str,
    "reason": str, "confidence": (int, float),
}


def _ip(value, errors, where):
    try:
        ipaddress.ip_address(value)
    except (ValueError, TypeError):
        errors.append(f"{where}: invalid IP address {value!r}")


def validate_alert(alert):
    errors = []
    if not isinstance(alert, dict):
        return ["alert: must be a JSON object"]
    for f in REQUIRED_ALERT_FIELDS:
        if f not in alert:
            errors.append(f"alert: missing required field '{f}'")
    if errors:
        return errors
    _ip(alert["source_ip"], errors, "alert.source_ip")
    _ip(alert["destination_ip"], errors, "alert.destination_ip")
    if not isinstance(alert["alert_type"], str) or not alert["alert_type"].strip():
        errors.append("alert.alert_type must be a non-empty string")
    if str(alert["severity"]).lower() not in SEVERITIES:
        errors.append(f"alert.severity must be one of {SEVERITIES}")
    for key, typ in OPTIONAL_ALERT_FIELDS.items():
        if key in alert and (isinstance(alert[key], bool) or not isinstance(alert[key], typ)):
            errors.append(f"alert.{key}: wrong type {type(alert[key]).__name__}")
    for key in ("timestamp", "first_seen", "last_seen"):
        if key in alert:
            try:
                datetime.fromisoformat(alert[key])
            except (ValueError, TypeError):
                errors.append(f"alert.{key}: not ISO-8601: {alert[key]!r}")
    for key in ("targets",):
        for ip in alert.get(key, []) if isinstance(alert.get(key), list) else []:
            _ip(ip, errors, f"alert.{key}")
    return errors


def validate_decision(decision):
    errors = []
    if not isinstance(decision, dict):
        return ["decision: must be a JSON object"]
    for key, typ in DECISION_FIELDS.items():
        if key not in decision:
            errors.append(f"decision: missing field '{key}'")
        elif isinstance(decision[key], bool) or not isinstance(decision[key], typ):
            errors.append(f"decision.{key}: wrong type {type(decision[key]).__name__}")
    if errors:
        return errors
    if decision["risk_level"] not in RISK_LEVELS:
        errors.append(f"decision.risk_level must be one of {RISK_LEVELS}")
    if decision["recommended_action"] not in ALLOWED_ACTIONS:
        errors.append(f"decision.recommended_action must be one of {ALLOWED_ACTIONS}")
    if not 0 <= decision["confidence"] <= 1:
        errors.append("decision.confidence must be between 0 and 1")
    if not decision["reason"].strip():
        errors.append("decision.reason must not be empty")
    return errors
