#!/usr/bin/env bash
# Run Snort 3 live on h1's link and write JSON alerts to snort/logs/alert_json.txt
#
# Usage:  sudo ./snort/run_snort.sh [rules_file]      (default: snort/test.rules)
# Env overrides: SNORT_LUA (config path), SNORT_IFACE (interface, default s1-eth1)
# Stop with Ctrl-C. The lab (network/topology.py) must already be running.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RULES="${1:-$ROOT/snort/test.rules}"
CONF="${SNORT_LUA:-/usr/local/etc/snort/snort.lua}"
IFACE="${SNORT_IFACE:-s1-eth1}"
LOGDIR="$ROOT/snort/logs"

if [ "$(id -u)" -ne 0 ]; then echo "Run with sudo."; exit 1; fi
if ! ip link show "$IFACE" >/dev/null 2>&1; then
  echo "Interface $IFACE not found. Is network/topology.py running?"; exit 1
fi
[ -f "$RULES" ] || { echo "Rules file not found: $RULES"; exit 1; }

mkdir -p "$LOGDIR"
# Snort runs as root; give the log files back to the real user on exit.
trap 'chown -R "${SUDO_USER:-root}" "$LOGDIR" 2>/dev/null' EXIT

snort -c "$CONF" -R "$RULES" -i "$IFACE" --daq afpacket -k none -l "$LOGDIR" \
  --lua "alert_json = { file = true, fields = 'timestamp pkt_num proto dir src_addr src_port dst_addr dst_port sid msg priority action' }"
