"""
mininet_interface.py - the ONLY way agents touch the lab network.

How it works
------------
topology.py runs in one terminal (sudo python3 network/topology.py) and leaves
the Mininet CLI open. This module runs in another terminal (as root) and uses
Mininet's `mnexec` helper to execute a fixed nmap command inside h1's network
namespace. No Mininet object is needed.

Security model
--------------
* No generic "run command" function exists.
* Operations come from a fixed whitelist; flags are hardcoded.
* The caller may only supply: operation name, target IP, optional port list.
* Targets must be valid IPv4 AND in ALLOWED_TARGETS (lab hosts only).
* Commands run as an argument list (shell=False), never a shell string.
* Every request, accepted or rejected, is passed to an optional log hook.
* Rejections return an error dict (never raise) so the LLM can adapt.
"""
import ipaddress
import os
import re
import subprocess
import time

# ---- Lab configuration -----------------------------------------------------
ATTACKER = "h1"
ATTACKER_IP = "10.0.0.1"
ALLOWED_TARGETS = ("10.0.0.2", "10.0.0.3")   # h1 is deliberately excluded
MAX_PORTS = 100
SCAN_TIMEOUT = 60          # seconds, enforced with `timeout` inside the host
MAX_OUTPUT_CHARS = 8000    # keep results small enough for an LLM context

# Fixed command templates. Flags are not caller-controllable.
APPROVED_OPERATIONS = {
    "ping_sweep":   ["nmap", "-n", "-sn"],
    "port_scan":    ["nmap", "-n", "-sT", "-Pn"],
    "service_scan": ["nmap", "-n", "-sV", "-Pn"],
}


class ValidationError(Exception):
    """Request violates the lab policy."""


# ---- Validation ------------------------------------------------------------
def validate_operation(operation):
    if not isinstance(operation, str) or operation not in APPROVED_OPERATIONS:
        raise ValidationError(
            f"Operation {operation!r} is not approved. "
            f"Approved: {sorted(APPROVED_OPERATIONS)}"
        )
    return operation


def validate_target(target):
    if not isinstance(target, str):
        raise ValidationError(f"Target must be a string, got {type(target).__name__}")
    try:
        # IPv4Address rejects hostnames, CIDR, whitespace tricks, ';' etc.
        ip = str(ipaddress.IPv4Address(target))
    except ValueError:
        raise ValidationError(f"Invalid IPv4 address: {target!r}")
    if ip not in ALLOWED_TARGETS:
        raise ValidationError(
            f"Target {ip} is not an authorized lab host. Allowed: {list(ALLOWED_TARGETS)}"
        )
    return ip


def validate_ports(ports):
    if ports is None:
        return None
    if not isinstance(ports, (list, tuple)) or not ports:
        raise ValidationError("ports must be a non-empty list of integers")
    if len(ports) > MAX_PORTS:
        raise ValidationError(f"Too many ports (max {MAX_PORTS})")
    clean = set()
    for p in ports:
        if isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535:
            raise ValidationError(f"Invalid port: {p!r} (must be int 1-65535)")
        clean.add(p)
    return sorted(clean)


# ---- Execution -------------------------------------------------------------
def find_host_pid(host=ATTACKER):
    """Return the PID of the Mininet host shell (needed by mnexec)."""
    out = subprocess.run(
        ["pgrep", "-f", f"mininet:{host}$"],
        capture_output=True, text=True, timeout=5,
    )
    pids = out.stdout.split()
    if not pids:
        raise RuntimeError(
            f"Mininet host {host} not found. Is topology.py running? "
            f"(check: pgrep -af mininet:{host})"
        )
    return pids[0]


def mnexec_runner(argv):
    """Run argv inside h1's namespace. Returns (returncode, stdout, stderr)."""
    pid = find_host_pid(ATTACKER)
    prefix = [] if os.geteuid() == 0 else ["sudo"]
    full = prefix + ["mnexec", "-a", pid, "timeout", str(SCAN_TIMEOUT)] + argv
    proc = subprocess.run(
        full, capture_output=True, text=True, timeout=SCAN_TIMEOUT + 10, shell=False
    )
    return proc.returncode, proc.stdout, proc.stderr


def run_approved_scan(operation, target, ports=None, runner=mnexec_runner, log=None):
    """
    Validate and run one approved scan from h1.

    Returns a dict:
      ok, operation, target, ports, command, stdout, error, duration
    """
    started = time.time()
    result = {
        "ok": False, "operation": operation, "target": target, "ports": ports,
        "command": None, "stdout": "", "error": None, "duration": 0.0,
    }
    try:
        validate_operation(operation)
        ip = validate_target(target)
        clean_ports = validate_ports(ports)
        result["target"], result["ports"] = ip, clean_ports

        argv = list(APPROVED_OPERATIONS[operation])
        if clean_ports and operation != "ping_sweep":
            argv += ["-p", ",".join(map(str, clean_ports))]
        argv.append(ip)
        result["command"] = " ".join(argv)

        rc, out, err = runner(argv)
        result["stdout"] = out.strip()[:MAX_OUTPUT_CHARS]
        if rc == 0:
            result["ok"] = True
        elif rc == 124:
            result["error"] = f"TIMEOUT after {SCAN_TIMEOUT}s"
        else:
            result["error"] = f"EXECUTION FAILED (exit {rc}): {err.strip()[:500]}"
    except ValidationError as e:
        result["error"] = f"REJECTED: {e}"
    except Exception as e:  # runner/pid/subprocess problems
        result["error"] = f"EXECUTION FAILED: {e}"

    result["duration"] = round(time.time() - started, 2)
    if log:
        log({"event": "scan_request", **result})
    return result


def http_health_check(runner=mnexec_runner):
    """Fixed h1 -> h2 check; replaces the old `h1 python3 mininet_interface.py`."""
    rc, out, err = runner(["python3", "network/health_check.py"])
    return {"ok": rc == 0, "stdout": out.strip(), "error": err.strip() or None}


# ---- Runner for P1's Attack Agent ------------------------------------------
# attack_agent.run_attack(..., runner=agent_nmap_runner) makes the agent run on
# the VM (where it can reach the Claude API) while every nmap command is
# re-validated here and executed INSIDE h1. Defense in depth: the agent already
# builds fixed command templates; this refuses anything outside them.
LAB_NET = ipaddress.ip_network("10.0.0.0/24")
_NMAP_FLAGS = {"-n", "-sn", "-Pn", "-sS", "-sT", "-sV", "--version-light", "--send-ip"}
_PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")


def validate_agent_nmap_command(cmd):
    """Raise ValidationError unless cmd is one of the agent's approved nmap shapes."""
    if not isinstance(cmd, (list, tuple)) or len(cmd) < 3 or not all(isinstance(c, str) for c in cmd):
        raise ValidationError("command must be a list of strings")
    if cmd[0] != "nmap":
        raise ValidationError(f"only nmap may run, got {cmd[0]!r}")
    i = 1
    while i < len(cmd) - 1:                     # last item is the target
        tok = cmd[i]
        if tok in _NMAP_FLAGS:
            i += 1
            continue
        if i + 1 >= len(cmd) - 1:
            raise ValidationError(f"flag {tok!r} is missing its value")
        val = cmd[i + 1]
        if tok == "--top-ports" and val.isdigit() and 1 <= int(val) <= 1000:
            pass
        elif tok == "-p" and _PORTS_RE.match(val):
            pass
        elif tok == "--exclude" and all(_is_ipv4(x) for x in val.split(",")):
            pass
        elif tok == "-oX" and val == "-":
            pass
        else:
            raise ValidationError(f"nmap option not approved: {tok} {val}")
        i += 2
    target = cmd[-1]
    if "/" in target:
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            raise ValidationError(f"invalid subnet: {target!r}")
        if net.version != 4 or not net.subnet_of(LAB_NET):
            raise ValidationError(f"subnet {target} is outside the lab {LAB_NET}")
    else:
        validate_target(target)                 # single host: lab allowlist
    return list(cmd)


def _is_ipv4(text):
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


def agent_nmap_runner(cmd):
    """Runner hook for attack_agent: validate, run in h1, return stdout.
    Raises attack_agent.ToolError so the agent reports the problem to the LLM."""
    try:
        from attack_agent import ToolError
    except ImportError:
        ToolError = RuntimeError
    try:
        validate_agent_nmap_command(cmd)
    except ValidationError as e:
        raise ToolError(f"REJECTED by lab interface: {e}")
    try:
        rc, out, err = mnexec_runner(list(cmd))
    except Exception as e:
        raise ToolError(f"could not run inside h1: {e}")
    if rc == 124:
        raise ToolError(f"nmap timed out after {SCAN_TIMEOUT}s")
    if rc != 0:
        raise ToolError(f"nmap exited with {rc}: {err.strip()[:300]}")
    return out
