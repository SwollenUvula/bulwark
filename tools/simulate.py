#!/usr/bin/env python3
"""Generate synthetic traffic (JSONL) to demo and test the engine without root.

    python3 tools/simulate.py > /tmp/traffic.jsonl
    python3 -m bulwark.daemon --dry-run --replay /tmp/traffic.jsonl --gui-http 8080 -c examples/dev.toml

Scenario: normal LAN browsing + background internet noise, then a port scan,
an SSH brute-force, and a distributed attack on RDP from many addresses.
"""
import json
import random
import sys
import time

rng = random.Random(42)
t = time.time()
out = sys.stdout


def ev(kind, src, dst, dport, proto="tcp", syn=True, iface="eth0", dt=0.01):
    global t
    t += dt
    out.write(json.dumps({"ts": t, "kind": kind, "src": src, "dst": dst, "proto": proto,
                          "sport": rng.randint(1024, 65535), "dport": dport, "iface": iface, "syn": syn}) + "\n")


WAN_IP = "198.51.100.2"
for _ in range(3000):                         # normal traffic
    ev("new", f"192.168.1.{rng.randint(100, 140)}", f"93.184.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
       rng.choice([443, 443, 443, 80, 53]), dt=0.02)
    if rng.random() < 0.05:                   # background internet noise
        ev("drop", f"203.0.113.{rng.randint(1, 254)}", WAN_IP, rng.choice([23, 445, 8080]))
for p in range(1, 120):                       # port scan
    ev("drop", "45.33.32.156", WAN_IP, p, dt=0.05)
for _ in range(40):                           # SSH brute force (port 22 open)
    ev("new", "185.220.101.9", WAN_IP, 22, dt=0.5)
for n in range(60):                           # distributed attack on a forwarded RDP port
    ev("new", f"100.{64 + n % 50}.{n}.{rng.randint(1, 254)}", WAN_IP, 3389, dt=0.1)
