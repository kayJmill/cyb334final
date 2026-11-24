#!/usr/bin/env python3
"""
attack_agent.py — Attack Agent for the CYB 334 agentic pen-testing lab (Track A).

Pipeline position:
    [ Attack Agent ]  ->  Monitoring Agent (Snort3)  ->  Response Agent

What it does
------------
1. Takes a lab target (one host or a small subnet inside the Mininet network).
2. Sends the goal to an LLM (Claude API) with tool-calling. The LLM can only
   choose from a short allow-list of RECONNAISSANCE tools (Nmap and Scapy):
       ping_sweep, port_scan, service_scan, scapy_arp_scan, scapy_syn_probe
3. After every tool runs, the structured result is sent back to the LLM, so
   the NEXT scan is chosen from the PREVIOUS results. Example: it only runs a
   service scan on ports that a port scan found open. This is the "agentic"
   part: the order of scans is not hard-coded.
4. Guardrails check every request before anything runs: target must be inside
   the lab subnet, never an excluded host (e.g. the monitor), ports must be
   valid and limited, repeats are refused, and there is a step budget.
5. The LLM ends the run by calling `finish` with a short summary.
6. Every AI decision, command, result and guardrail refusal is logged to
   logs/attack_log.jsonl.

This agent does RECONNAISSANCE ONLY. There are no exploit, brute-force, or
Nmap script (NSE) options, and the LLM cannot pass raw command arguments.

If no ANTHROPIC_API_KEY is set (or --mock is passed), a transparent rule-based
planner chooses the scans instead. It uses the same tools, the same guardrails
and the same logging. The log always records which engine made each decision.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = Path(os.environ.get("ATTACK_LOG_DIR", BASE_DIR / "logs"))
ATTACK_LOG = LOG_DIR / "attack_log.jsonl"

MODEL = os.environ.get("CLAUDE_MODEL", "claude-sonnet-5-5")
MAX_STEPS = int(os.environ.get("ATTACK_MAX_STEPS", "12"))  # tool runs per run
STEP_DELAY = float(os.environ.get("ATTACK_STEP_DELAY", "0"))  # seconds between scans
COMMAND_TIMEOUT = int(os.environ.get("ATTACK_COMMAND_TIMEOUT", "180"))

# Only these addresses may ever be scanned.
LAB_SUBNET = ipaddress.ip_network(os.environ.get("LAB_SUBNET", "10.0.0.0/24"), strict=False)
# Never scan these (monitor host, controller, the attacker itself).
# Same variable name as the Response Agent so the team can share one .env.
EXCLUDED_IPS = {
    ip.strip() for ip in os.environ.get("PROTECTED_IPS", "").split(",") if ip.strip()
} | {ip.strip() for ip in os.environ.get("ATTACK_SELF_IP", "").split(",") if ip.strip()}

MAX_NETWORK_SIZE = 256        # largest subnet a sweep may cover (/24)
MAX_SERVICE_PORTS = 64        # ports in one service_scan
MAX_SYN_PROBE_PORTS = 20      # ports in one scapy_syn_probe

PORT_SCOPES: dict[str, list[str]] = {
    "top100": ["--top-ports", "100"],
    "top1000": ["--top-ports", "1000"],
    "well_known": ["-p", "1-1024"],
}

SYSTEM_PROMPT = """You are the Attack Agent in an ISOLATED cybersecurity lab network \
(Mininet) used for a university class. Your job is network RECONNAISSANCE ONLY: find \
which hosts are up, which ports are open, and which services run on them. A separate \
Monitoring Agent (Snort3) is watching and a Response Agent reacts to what it sees, so \
your scans are the test traffic for them.

Rules:
- Use ONLY the tools you are given. Do not ask for exploits, passwords, or anything else.
- Every tool call must include a short `reasoning` that cites the earlier result that \
led to it (for example: "10.0.0.2 showed ports 22,80 open, so I will identify the services").
- Choose each next scan from the PREVIOUS results. Do not scan something a result \
already covered, and do not run a service scan on ports that were not found open.
- You have a limited number of tool runs. Be efficient: discover hosts first, then \
ports, then services.
- If a tool is refused or fails, read the message and choose a different action.
- When the hosts, open ports and services are mapped (or the budget is nearly used), \
call `finish` with a short summary of what you found."""

REASONING = {
    "type": "string",
    "description": "One sentence: which earlier result (or the goal) led to this scan.",
}
TARGET_HOST = {"type": "string", "description": "A single lab IPv4 address, e.g. 10.0.0.2"}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "ping_sweep",
        "description": "Nmap host discovery (no port scan). Finds which hosts in a lab host or subnet are up.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Lab IPv4 address or CIDR subnet, e.g. 10.0.0.0/24"},
                "reasoning": REASONING,
            },
            "required": ["target", "reasoning"],
        },
    },
    {
        "name": "port_scan",
        "description": "Nmap TCP port scan of ONE host. Reports open ports.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": TARGET_HOST,
                "scope": {
                    "type": "string",
                    "enum": list(PORT_SCOPES),
                    "description": "top100 = 100 common ports (fast); top1000 = 1000 common ports; well_known = ports 1-1024",
                },
                "reasoning": REASONING,
            },
            "required": ["target", "scope", "reasoning"],
        },
    },
    {
        "name": "service_scan",
        "description": "Nmap service/version detection on specific ports of ONE host. Use only ports already found open.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": TARGET_HOST,
                "ports": {"type": "string", "description": "Comma-separated ports, e.g. '22,80,443'"},
                "reasoning": REASONING,
            },
            "required": ["target", "ports", "reasoning"],
        },
    },
    {
        "name": "scapy_arp_scan",
        "description": "Scapy ARP scan of the local lab subnet. Finds live hosts on the same layer-2 network.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Lab CIDR subnet, e.g. 10.0.0.0/24"},
                "reasoning": REASONING,
            },
            "required": ["target", "reasoning"],
        },
    },
    {
        "name": "scapy_syn_probe",
        "description": (
            f"Scapy: send a TCP SYN to a few specific ports (max {MAX_SYN_PROBE_PORTS}) on ONE host "
            "to double-check whether they are open."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target": TARGET_HOST,
                "ports": {"type": "string", "description": "Comma-separated ports, e.g. '22,80'"},
                "reasoning": REASONING,
            },
            "required": ["target", "ports", "reasoning"],
        },
    },
    {
        "name": "finish",
        "description": "End the run. Call this when reconnaissance is complete.",
        "input_schema": {
            "type": "object",
            "properties": {
                "summary": {"type": "string", "description": "Short summary of hosts, open ports and services found."},
                "reasoning": REASONING,
            },
            "required": ["summary"],
        },
    },
]
# Scapy tools are OFF by default: outside h1 they would send packets on the
# VM's real network. Set ATTACK_ENABLE_SCAPY=1 to turn them back on.
if os.environ.get("ATTACK_ENABLE_SCAPY", "0") != "1":
    TOOLS = [t for t in TOOLS if not t["name"].startswith("scapy_")]
SCAN_TOOLS = [t["name"] for t in TOOLS if t["name"] != "finish"]


# --------------------------------------------------------------------------- #
# Helpers: time and logging
# --------------------------------------------------------------------------- #


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def append_log(record: dict[str, Any]) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with ATTACK_LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, default=str) + "\n")


# --------------------------------------------------------------------------- #
# Guardrails: validate every request BEFORE anything runs
# --------------------------------------------------------------------------- #


class GuardrailError(ValueError):
    """The requested scan is not allowed. The message goes back to the LLM."""


class ToolError(RuntimeError):
    """The tool could not run (nmap missing, timeout, ...)."""


_PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")


def validate_host(target: Any) -> str:
    """Single host: valid IPv4, inside the lab subnet, not excluded."""
    try:
        ip = ipaddress.ip_address(str(target).strip())
    except ValueError as exc:
        raise GuardrailError(f"{target!r} is not a valid IP address.") from exc
    if ip.version != 4:
        raise GuardrailError("Only IPv4 targets are allowed.")
    if ip not in LAB_SUBNET:
        raise GuardrailError(f"{ip} is outside the lab subnet {LAB_SUBNET}; refusing to scan.")
    if str(ip) in EXCLUDED_IPS:
        raise GuardrailError(f"{ip} is on the excluded list and may not be scanned.")
    return str(ip)


def validate_target(target: Any, allow_network: bool = True) -> str:
    """Host or small subnet inside the lab. Returns the normalised target string."""
    text = str(target).strip()
    if "/" not in text:
        return validate_host(text)
    if not allow_network:
        raise GuardrailError("This tool needs a single host, not a subnet.")
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise GuardrailError(f"{target!r} is not a valid subnet.") from exc
    if net.version != 4 or not net.subnet_of(LAB_SUBNET):
        raise GuardrailError(f"{net} is not inside the lab subnet {LAB_SUBNET}; refusing to scan.")
    if net.num_addresses > MAX_NETWORK_SIZE:
        raise GuardrailError(f"{net} is too large (max {MAX_NETWORK_SIZE} addresses).")
    return str(net)


def validate_ports(ports: Any, max_ports: int) -> tuple[str, list[int]]:
    """Return (normalised port string, sorted port list). Rejects anything odd."""
    text = str(ports).replace(" ", "")
    if not _PORTS_RE.match(text):
        raise GuardrailError(f"Ports {ports!r} must look like '22,80,8000-8010'.")
    found: set[int] = set()
    for part in text.split(","):
        lo, _, hi = part.partition("-")
        lo_i, hi_i = int(lo), int(hi or lo)
        if not (1 <= lo_i <= hi_i <= 65535):
            raise GuardrailError(f"Port range {part!r} is not valid (1-65535, low to high).")
        found.update(range(lo_i, hi_i + 1))
        if len(found) > max_ports:
            raise GuardrailError(f"Too many ports (max {max_ports} for this tool).")
    plist = sorted(found)
    return ",".join(str(p) for p in plist), plist


def validate_request(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Check one tool request. Returns clean args or raises GuardrailError."""
    if tool not in SCAN_TOOLS:
        raise GuardrailError(f"Unknown or disallowed tool {tool!r}. Allowed: {', '.join(SCAN_TOOLS)}.")
    if "target" not in args:
        raise GuardrailError("Missing required field: target.")
    clean: dict[str, Any] = {}
    if tool in ("ping_sweep", "scapy_arp_scan"):
        clean["target"] = validate_target(args["target"], allow_network=True)
        if tool == "scapy_arp_scan" and "/" not in clean["target"]:
            clean["target"] = f"{clean['target']}/32"
    else:
        clean["target"] = validate_host(args["target"])
    if tool == "port_scan":
        scope = args.get("scope")
        if scope not in PORT_SCOPES:
            raise GuardrailError(f"scope must be one of {list(PORT_SCOPES)}.")
        clean["scope"] = scope
    elif tool == "service_scan":
        clean["ports"], _ = validate_ports(args.get("ports", ""), MAX_SERVICE_PORTS)
    elif tool == "scapy_syn_probe":
        clean["ports"], _ = validate_ports(args.get("ports", ""), MAX_SYN_PROBE_PORTS)
    return clean


# --------------------------------------------------------------------------- #
# Tools (Nmap + Scapy). Each returns (command_text, hosts) where hosts is a list
# of {"ip", "up", "ports": [{"port","protocol","state","service","version"}]}
# --------------------------------------------------------------------------- #


def default_runner(cmd: list[str]) -> str:
    """Run a command (list form, no shell) and return stdout."""
    if shutil.which(cmd[0]) is None:
        raise ToolError(f"{cmd[0]} is not installed on this machine.")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=COMMAND_TIMEOUT, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"{cmd[0]} timed out after {COMMAND_TIMEOUT}s.") from exc
    if proc.returncode != 0:
        raise ToolError(f"{cmd[0]} exited with {proc.returncode}: {proc.stderr.strip()[:300]}")
    return proc.stdout


def _exclude_args() -> list[str]:
    return ["--exclude", ",".join(sorted(EXCLUDED_IPS))] if EXCLUDED_IPS else []


def parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    """Turn `nmap -oX -` output into a compact list of hosts."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ToolError(f"Could not read nmap output: {exc}") from exc
    hosts = []
    for h in root.findall("host"):
        status = h.find("status")
        addr = next((a for a in h.findall("address") if a.get("addrtype") == "ipv4"), None)
        if addr is None:
            continue
        ports = []
        for p in h.findall("./ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = p.find("service")
            version = " ".join(x for x in (svc.get("product"), svc.get("version")) if x) if svc is not None else ""
            ports.append(
                {
                    "port": int(p.get("portid")),
                    "protocol": p.get("protocol"),
                    "state": "open",
                    "service": svc.get("name") if svc is not None else None,
                    "version": version or None,
                }
            )
        hosts.append({"ip": addr.get("addr"), "up": status is not None and status.get("state") == "up", "ports": ports})
    return hosts


def tool_ping_sweep(args: dict[str, Any], runner: Callable[[list[str]], str]) -> tuple[str, list[dict[str, Any]]]:
    cmd = ["nmap", "-n", "-sn", "--send-ip", *_exclude_args(), "-oX", "-", args["target"]]
    return " ".join(cmd), parse_nmap_xml(runner(cmd))


def tool_port_scan(args: dict[str, Any], runner: Callable[[list[str]], str]) -> tuple[str, list[dict[str, Any]]]:
    technique = "-sS" if hasattr(os, "geteuid") and os.geteuid() == 0 else "-sT"  # SYN scan needs root
    cmd = ["nmap", "-n", "-Pn", technique, *PORT_SCOPES[args["scope"]], "-oX", "-", args["target"]]
    return " ".join(cmd), parse_nmap_xml(runner(cmd))


def tool_service_scan(args: dict[str, Any], runner: Callable[[list[str]], str]) -> tuple[str, list[dict[str, Any]]]:
    cmd = ["nmap", "-n", "-Pn", "-sV", "--version-light", "-p", args["ports"], "-oX", "-", args["target"]]
    return " ".join(cmd), parse_nmap_xml(runner(cmd))


def tool_scapy_arp_scan(args: dict[str, Any], runner: Callable[[list[str]], str]) -> tuple[str, list[dict[str, Any]]]:
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore
    except ImportError as exc:
        raise ToolError("scapy is not installed (pip install scapy).") from exc
    net = args["target"]
    answered, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=net), timeout=2, verbose=False)
    hosts = [
        {"ip": rcv.psrc, "up": True, "ports": [], "mac": rcv.hwsrc}
        for _snd, rcv in answered
        if rcv.psrc not in EXCLUDED_IPS
    ]
    return f"scapy: Ether/ARP who-has {net}", hosts


def tool_scapy_syn_probe(args: dict[str, Any], runner: Callable[[list[str]], str]) -> tuple[str, list[dict[str, Any]]]:
    try:
        from scapy.all import IP, TCP, sr1  # type: ignore
    except ImportError as exc:
        raise ToolError("scapy is not installed (pip install scapy).") from exc
    host = args["target"]
    _, plist = validate_ports(args["ports"], MAX_SYN_PROBE_PORTS)
    open_ports = []
    for port in plist:
        reply = sr1(IP(dst=host) / TCP(dport=port, flags="S"), timeout=1, verbose=False)
        if reply is not None and reply.haslayer(TCP) and int(reply[TCP].flags) & 0x12 == 0x12:  # SYN+ACK
            open_ports.append({"port": port, "protocol": "tcp", "state": "open", "service": None, "version": None})
    return f"scapy: TCP SYN to {host} ports {args['ports']}", [{"ip": host, "up": True, "ports": open_ports}]


EXECUTORS: dict[str, Callable[..., tuple[str, list[dict[str, Any]]]]] = {
    "ping_sweep": tool_ping_sweep,
    "port_scan": tool_port_scan,
    "service_scan": tool_service_scan,
    "scapy_arp_scan": tool_scapy_arp_scan,
    "scapy_syn_probe": tool_scapy_syn_probe,
}
if os.environ.get("ATTACK_ENABLE_SCAPY", "0") != "1":
    EXECUTORS = {k: v for k, v in EXECUTORS.items() if not k.startswith("scapy_")}


# --------------------------------------------------------------------------- #
# State: what the agent has learned so far (this is what the LLM reasons over)
# --------------------------------------------------------------------------- #


class Findings:
    """Hosts, open ports and services discovered so far, plus scans already done."""

    def __init__(self) -> None:
        self.hosts: dict[str, dict[str, Any]] = {}
        self.done: set[str] = set()

    @staticmethod
    def key(tool: str, args: dict[str, Any]) -> str:
        return json.dumps([tool, args], sort_keys=True)

    def already_done(self, tool: str, args: dict[str, Any]) -> bool:
        return self.key(tool, args) in self.done

    def mark_done(self, tool: str, args: dict[str, Any]) -> None:
        self.done.add(self.key(tool, args))

    def merge(self, hosts: list[dict[str, Any]]) -> None:
        for h in hosts:
            rec = self.hosts.setdefault(h["ip"], {"ip": h["ip"], "up": False, "ports": {}})
            rec["up"] = rec["up"] or bool(h.get("up"))
            if h.get("mac"):
                rec["mac"] = h["mac"]
            for p in h.get("ports", []):
                old = rec["ports"].get(p["port"], {})
                # keep service info we already have if the new result has none
                merged = {**old, **{k: v for k, v in p.items() if v is not None}}
                rec["ports"][p["port"]] = merged

    def snapshot(self) -> list[dict[str, Any]]:
        out = []
        for ip in sorted(self.hosts, key=lambda s: ipaddress.ip_address(s)):
            rec = self.hosts[ip]
            out.append({**{k: v for k, v in rec.items() if k != "ports"},
                        "ports": [rec["ports"][p] for p in sorted(rec["ports"])]})
        return out

    def has_scan(self, tool: str, ip: str) -> bool:
        return any(json.loads(k)[0] == tool and json.loads(k)[1].get("target") == ip for k in self.done)


# --------------------------------------------------------------------------- #
# Decision engines
# --------------------------------------------------------------------------- #


def plan_with_rules(goal_target: str, findings: Findings) -> dict[str, Any]:
    """
    Transparent rule-based planner (used with --mock or when the API is unavailable).
    Same idea as the LLM: each step depends on what earlier steps found.
    Returns {"tool": ..., "input": {...}} (input includes a reasoning string).
    """
    is_network = "/" in goal_target
    if not findings.done:
        if is_network:
            return {"tool": "ping_sweep", "input": {
                "target": goal_target,
                "reasoning": "Rule-based: no results yet, so discover which hosts are up first."}}
        return {"tool": "port_scan", "input": {
            "target": goal_target, "scope": "top100",
            "reasoning": "Rule-based: single target, so start with a quick port scan."}}

    for ip, rec in sorted(findings.hosts.items()):
        if rec["up"] and ip not in EXCLUDED_IPS and not findings.has_scan("port_scan", ip):
            return {"tool": "port_scan", "input": {
                "target": ip, "scope": "top100",
                "reasoning": f"Rule-based: {ip} is up and has not been port scanned yet."}}

    for ip, rec in sorted(findings.hosts.items()):
        open_ports = sorted(rec["ports"])
        if open_ports and not findings.has_scan("service_scan", ip):
            ports = ",".join(str(p) for p in open_ports[:MAX_SERVICE_PORTS])
            return {"tool": "service_scan", "input": {
                "target": ip, "ports": ports,
                "reasoning": f"Rule-based: {ip} has open ports {ports}; identify the services."}}

    return {"tool": "finish", "input": {
        "summary": "Rule-based: every discovered host was port scanned and every open port was identified.",
        "reasoning": "Rule-based: nothing left to scan."}}


def _result_for_llm(tool: str, clean: dict[str, Any], hosts: list[dict[str, Any]], findings: Findings,
                    steps_left: int) -> str:
    return json.dumps({
        "tool": tool, "target": clean.get("target"),
        "result": hosts,
        "all_findings_so_far": findings.snapshot(),
        "tool_runs_left": steps_left,
    })


# --------------------------------------------------------------------------- #
# Running one scan step (guardrails -> tool -> log)
# --------------------------------------------------------------------------- #


def run_step(
    step_no: int,
    tool: str,
    args: dict[str, Any],
    findings: Findings,
    run_id: str,
    engine: str,
    executors: dict[str, Callable[..., Any]],
    runner: Callable[[list[str]], str],
) -> tuple[bool, dict[str, Any]]:
    """
    Run one scan request. Returns (ran_ok, info). `info` always has a "message"
    for the LLM; on success it has "hosts". Everything is logged.
    """
    ai_decision = {"tool": tool, "input": args, "reasoning": args.get("reasoning")}
    record: dict[str, Any] = {
        "timestamp": now_iso(), "run_id": run_id, "event": "step", "step": step_no,
        "engine": engine, "ai_decision": ai_decision,
    }
    started = time.monotonic()
    try:
        clean = validate_request(tool, args)
        if findings.already_done(tool, clean):
            raise GuardrailError("This exact scan was already run. Pick a different action or call finish.")
        command, hosts = executors[tool](clean, runner)
    except GuardrailError as exc:
        record.update(status="refused", problem=str(exc))
        append_log(record)
        return False, {"message": f"REFUSED: {exc}"}
    except ToolError as exc:
        record.update(status="tool_error", problem=str(exc))
        append_log(record)
        return False, {"message": f"TOOL ERROR: {exc}"}

    findings.mark_done(tool, clean)
    findings.merge(hosts)
    record.update(status="ok", command=command, validated_input=clean, result=hosts,
                  duration_s=round(time.monotonic() - started, 2))
    append_log(record)
    return True, {"message": "ok", "clean": clean, "hosts": hosts}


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


def run_attack(
    target: str,
    client: Any | None = None,
    use_llm: bool = True,
    max_steps: int | None = None,
    executors: dict[str, Callable[..., Any]] | None = None,
    runner: Callable[[list[str]], str] | None = None,
    verbose: bool = False,
) -> dict[str, Any]:
    """
    Main function: run one reconnaissance session against a lab target.

    target      lab IPv4 address or subnet, e.g. "10.0.0.2" or "10.0.0.0/24"
    client      an anthropic.Anthropic() client; created from env if None
    use_llm     False forces the rule-based planner
    max_steps   limit on scan tool runs (default ATTACK_MAX_STEPS)
    executors   override the tool functions (used by tests)
    runner      override the command runner (used by tests)

    Returns the final report dict (also logged).
    """
    executors = executors or EXECUTORS
    runner = runner or default_runner
    max_steps = max_steps or MAX_STEPS
    target = validate_target(target, allow_network=True)  # raises GuardrailError for bad targets

    run_id = uuid.uuid4().hex[:8]
    findings = Findings()
    engine = "rule-based"
    engine_note: str | None = None
    summary = ""
    steps_run = 0  # scan tool runs that actually executed
    attempts = 0   # requests including refused ones (so refusals cannot loop forever)

    if use_llm:
        client = client or make_client()
        if client is None:
            engine_note = "No ANTHROPIC_API_KEY set; used rule-based planner."
        else:
            engine = f"llm:{MODEL}"

    append_log({"timestamp": now_iso(), "run_id": run_id, "event": "run_start", "target": target,
                "engine": engine, "engine_note": engine_note, "lab_subnet": str(LAB_SUBNET),
                "excluded_ips": sorted(EXCLUDED_IPS), "max_steps": max_steps})

    def emit(msg: str) -> None:
        if verbose:
            print(msg, flush=True)

    messages: list[dict[str, Any]] = [{
        "role": "user",
        "content": (
            f"Lab target: {target}\nLab subnet: {LAB_SUBNET}\nTool-run budget: {max_steps}\n"
            "Map the live hosts, open ports and services. Start now."
        ),
    }]
    nudged = False

    def execute(tool: str, args: dict[str, Any], eng: str) -> tuple[bool, dict[str, Any]]:
        nonlocal steps_run, attempts
        attempts += 1
        emit(f"[{eng}] {tool}({json.dumps({k: v for k, v in args.items() if k != 'reasoning'})})"
             f"  why: {args.get('reasoning')}")
        ok, info = run_step(attempts, tool, args, findings, run_id, eng, executors, runner)
        if ok:
            steps_run += 1
            if STEP_DELAY:
                time.sleep(STEP_DELAY)
        else:
            emit(f"    -> {info['message']}")
        return ok, info

    # ---- LLM loop --------------------------------------------------------- #
    llm_active = engine.startswith("llm:")
    finished = False
    while llm_active and not finished and attempts < max_steps * 2 and steps_run < max_steps:
        try:
            resp = client.messages.create(model=MODEL, max_tokens=1024, system=SYSTEM_PROMPT,
                                          tools=TOOLS, messages=messages)
        except Exception as exc:  # network/API failure -> keep going with rules from current state
            engine_note = f"LLM call failed ({type(exc).__name__}: {exc}); continued with rule-based planner."
            engine = "llm+rule-based fallback"
            llm_active = False
            append_log({"timestamp": now_iso(), "run_id": run_id, "event": "engine_fallback", "note": engine_note})
            break
        messages.append({"role": "assistant", "content": resp.content})

        tool_results = []
        for block in resp.content:
            btype = getattr(block, "type", None)
            if btype == "text" and getattr(block, "text", "").strip():
                append_log({"timestamp": now_iso(), "run_id": run_id, "event": "ai_text", "text": block.text.strip()})
            if btype != "tool_use":
                continue
            args = dict(block.input or {})
            if block.name == "finish":
                summary = str(args.get("summary", ""))
                append_log({"timestamp": now_iso(), "run_id": run_id, "event": "ai_finish",
                            "ai_decision": {"tool": "finish", "input": args}})
                tool_results.append({"type": "tool_result", "tool_use_id": block.id, "content": "Run finished."})
                finished = True
                continue
            if steps_run >= max_steps:
                content = "REFUSED: tool-run budget used up. Call finish now."
            else:
                ok, info = execute(block.name, args, engine)
                content = (_result_for_llm(block.name, info["clean"], info["hosts"], findings,
                                           max_steps - steps_run) if ok else info["message"])
            tool_results.append({"type": "tool_result", "tool_use_id": block.id, "content": content})

        if tool_results:
            messages.append({"role": "user", "content": tool_results})
        elif not nudged:
            messages.append({"role": "user", "content": "Please continue with a tool call, or call finish."})
            nudged = True
        else:
            engine_note = engine_note or "LLM stopped without calling finish."
            break

    # ---- Rule-based planner (mock mode, no key, or after an API failure) --- #
    if not finished and not llm_active:
        while steps_run < max_steps and attempts < max_steps * 2:
            plan = plan_with_rules(target, findings)
            if plan["tool"] == "finish":
                summary = plan["input"]["summary"]
                append_log({"timestamp": now_iso(), "run_id": run_id, "event": "ai_finish",
                            "ai_decision": {"tool": "finish", "input": plan["input"]}, "engine": "rule-based"})
                finished = True
                break
            ok, _info = execute(plan["tool"], plan["input"], "rule-based")
            if not ok:  # a refused/failed step is marked done so the planner moves on
                findings.mark_done(plan["tool"], {k: v for k, v in plan["input"].items() if k != "reasoning"})

    if steps_run == 0 and attempts > 0:
        # Nothing actually ran (tool errors or refusals). Do not report a clean result.
        summary = (f"No scans completed ({attempts} request(s) failed or were refused). "
                   f"Check {ATTACK_LOG} for the reasons (for example nmap not installed, or not run as root).")
    elif not finished and not summary:
        summary = "Stopped before finishing (tool-run budget reached or the agent stopped)."

    report = {
        "run_id": run_id,
        "target": target,
        "engine": engine,
        "engine_note": engine_note,
        "steps_run": steps_run,
        "summary": summary,
        "findings": findings.snapshot(),
    }
    append_log({"timestamp": now_iso(), "run_id": run_id, "event": "run_end", **report})
    return report


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CYB 334 Attack Agent (lab reconnaissance only)")
    ap.add_argument("target", help="Lab host or subnet, e.g. 10.0.0.2 or 10.0.0.0/24")
    ap.add_argument("--mock", action="store_true", help="Use the rule-based planner (no API calls)")
    ap.add_argument("--max-steps", type=int, default=None, help=f"Max scan runs (default {MAX_STEPS})")
    ap.add_argument("--quiet", action="store_true", help="Print only the final report JSON")
    args = ap.parse_args(argv)

    try:
        report = run_attack(args.target, use_llm=not args.mock, max_steps=args.max_steps, verbose=not args.quiet)
    except GuardrailError as exc:
        print(f"Target refused: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
