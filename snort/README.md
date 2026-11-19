# Snort 3 setup (verified on the team VM)

Snort 3.12.2.0 is installed at `/usr/local/bin/snort`, config at
`/usr/local/etc/snort/snort.lua`. DAQ modules `afpacket` and `pcap` are available.

**Verified:** Snort on `s1-eth1` (h1's link) sees ICMP and TCP traffic from h1 to
BOTH h2 and h3. (`s1-eth2` would only see h2's traffic, so don't use it.)

## Files
| File | Purpose |
|---|---|
| `test.rules` | Throwaway rules (sid 1000001-2) proving Snort sees traffic |
| `run_snort.sh` | Starts Snort live on `s1-eth1`, writes JSON alerts |
| `local.rules` | **P2's real detection rules** (use sids 1000101 and up) |
| `logs/alert_json.txt` | Snort output (git-ignored) |

## Run it
Terminal A (lab):
```
cd ~/cyb334final
sudo mn -c
sudo python3 network/topology.py
mininet> h2 mkdir -p /tmp/h2web
mininet> h2 echo "Hello from Host 2" > /tmp/h2web/index.html
mininet> h2 python3 -m http.server 80 --directory /tmp/h2web > /tmp/h2.log 2>&1 &
```
Terminal B (Snort):
```
sudo ./snort/run_snort.sh                    # test rules
sudo ./snort/run_snort.sh snort/local.rules  # real rules
```
Wait for `Commencing packet processing`. Then generate traffic (Terminal C):
```
mininet> h1 ping -c 2 10.0.0.2
sudo python3 -c "from network.mininet_interface import *; print(run_approved_scan('port_scan','10.0.0.3',[22,80]))"
```
Ctrl-C Snort when done, then `head -n 3 snort/logs/alert_json.txt`.

Validate a rules file without running live:
```
sudo snort -c /usr/local/etc/snort/snort.lua -R snort/local.rules -T
```

## What one alert looks like (one JSON object per line, one line per PACKET)
```
{ "timestamp" : "11/18-22:46:23.068692", "pkt_num" : 1, "proto" : "ICMP", "dir" : "C2S",
  "src_addr" : "10.0.0.1", "dst_addr" : "10.0.0.2", "sid" : 1000001,
  "msg" : "LAB TEST ICMP seen", "priority" : 0, "action" : "allow" }
```
TCP alerts also include `src_port` and `dst_port`; ICMP alerts do not.

## Mapping to the shared alert format (`shared/schemas.py`) - for P2's converter
| Shared field | From Snort |
|---|---|
| `source_ip` | `src_addr` |
| `destination_ip` | `dst_addr` |
| `alert_type` | decide from `sid` (e.g. ping sweep -> `ping_sweep`, SYN scan -> `port_scan`, HTTP probes -> `service_scan`) |
| `severity` | from `priority`: 1 -> high, 2 -> medium, 3 -> low |
| `signature`, `sid`, `protocol` | `msg`, `sid`, `proto` |
| `timestamp` | convert (see below) |
| `ports`, `event_count`, `first_seen`, `last_seen` | computed by aggregating packets |

## Things P2 must handle
1. **One line per packet.** A 100-port scan produces 100 lines. Do NOT send each to P3.
   Aggregate by (src, dst, sid) in a short time window into ONE alert with
   `event_count`, `ports`, `first_seen`, `last_seen`.
2. **Timestamp format** is `MM/DD-HH:MM:SS.ffffff` with no year; convert to ISO-8601.
3. **`priority` is 0** with the test rules. Add `priority:1|2|3;` (or a `classtype`) to the
   real rules, or every alert maps to the wrong severity.
4. **IPv6 noise.** The VM emits `fe80::... -> ff02::2` ICMPv6 packets that match a
   catch-all ICMP rule. Make real rules IPv4-specific (e.g. `icmp 10.0.0.0/24 any ->
   10.0.0.0/24 any ( itype:8; ... )` for echo requests).
5. **Root-owned logs.** Snort runs as root. `run_snort.sh` returns ownership to you on exit;
   if you start Snort by hand run `sudo chown -R $USER:$USER snort/logs` afterwards.
6. **Long commands:** if a pasted command gets cut off, use `run_snort.sh` instead.
7. I have not verified whether `alert_json.txt` appends or overwrites across runs; delete
   it before a clean demo run.

Questions about the lab or this setup: text the P4 (infrastructure) owner.
