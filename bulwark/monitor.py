"""Traffic event sources.

- KmsgSource: packets dropped/logged by the ruleset (kernel log, /dev/kmsg)
- ConntrackSource: every new connection (`conntrack -E -e NEW`)
- IfaceCounters: per-interface byte/packet rates from /sys
- ReplaySource: JSONL events, for simulation and tests
"""
from __future__ import annotations

import json
import logging
import os
import queue
import re
import subprocess
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from .ruleset import LOG_DROP, LOG_FWD, LOG_INTEL

log = logging.getLogger("bulwark.monitor")


@dataclass
class Event:
    ts: float
    kind: str          # drop | fwd_drop | intel_out | new
    src: str
    dst: str
    proto: str = ""
    sport: int = 0
    dport: int = 0
    iface: str = ""
    syn: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


_KV = re.compile(r"(\w+)=(\S*)")


def parse_kmsg(line: str, now: float | None = None) -> Event | None:
    for prefix, kind in ((LOG_DROP, "drop"), (LOG_FWD, "fwd_drop"), (LOG_INTEL, "intel_out")):
        idx = line.find(prefix.strip())
        if idx >= 0:
            break
    else:
        return None
    body = line[idx:]
    kv = dict(_KV.findall(body))
    if "SRC" not in kv:
        return None
    def num(k):
        try:
            return int(kv.get(k, 0))
        except ValueError:
            return 0
    return Event(ts=now or time.time(), kind=kind, src=kv["SRC"], dst=kv.get("DST", ""),
                 proto=kv.get("PROTO", "").lower(), sport=num("SPT"), dport=num("DPT"),
                 iface=kv.get("IN", ""), syn=" SYN " in body + " ")


_CT = re.compile(r"\[NEW\]\s+(\w+)\s+\d+\s+(?:\d+\s+)?(?:\w+\s+)?src=(\S+) dst=(\S+)(?: sport=(\d+) dport=(\d+))?")


def parse_conntrack(line: str, now: float | None = None) -> Event | None:
    m = _CT.search(line)
    if not m:
        return None
    proto, src, dst, sp, dp = m.groups()
    return Event(ts=now or time.time(), kind="new", src=src, dst=dst, proto=proto,
                 sport=int(sp or 0), dport=int(dp or 0), syn=proto == "tcp")


class _Thread(threading.Thread):
    def __init__(self, out: queue.Queue):
        super().__init__(daemon=True)
        self.out = out
        self.stop = threading.Event()


class KmsgSource(_Thread):
    def run(self):
        try:
            fd = os.open("/dev/kmsg", os.O_RDONLY)
            os.lseek(fd, 0, os.SEEK_END)
        except OSError as e:
            log.warning("kernel log unavailable: %s", e)
            return
        with os.fdopen(fd, "rb", buffering=0) as f:
            while not self.stop.is_set():
                try:
                    rec = f.read(8192)
                except OSError:          # EPIPE when the ring buffer wraps
                    continue
                if ev := parse_kmsg(rec.decode("utf-8", "replace")):
                    self.out.put(ev)


class ConntrackSource(_Thread):
    def run(self):
        try:
            p = subprocess.Popen(["conntrack", "-E", "-e", "NEW"], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, text=True)
        except OSError as e:
            log.warning("conntrack unavailable: %s", e)
            return
        for line in p.stdout:
            if self.stop.is_set():
                p.terminate()
                break
            if ev := parse_conntrack(line):
                self.out.put(ev)


class ReplaySource(_Thread):
    def __init__(self, out: queue.Queue, path: Path, speed: float = 0.0):
        super().__init__(out)
        self.path, self.speed = Path(path), speed

    def run(self):
        for line in self.path.read_text().splitlines():
            if self.stop.is_set():
                break
            if line.strip():
                self.out.put(Event(**json.loads(line)))
                if self.speed:
                    time.sleep(self.speed)


class IfaceCounters:
    def __init__(self, sysfs: Path = Path("/sys/class/net")):
        self.sysfs = sysfs
        self.prev: dict[str, tuple[float, int, int]] = {}

    def sample(self) -> dict[str, float]:
        """Returns {'eth0_rx_bps': ..., 'eth0_tx_bps': ...} since last sample."""
        out, now = {}, time.time()
        if not self.sysfs.is_dir():
            return out
        for d in self.sysfs.iterdir():
            if not (d / "device").exists():
                continue
            try:
                rx = int((d / "statistics/rx_bytes").read_text())
                tx = int((d / "statistics/tx_bytes").read_text())
            except (OSError, ValueError):
                continue
            if d.name in self.prev:
                t0, rx0, tx0 = self.prev[d.name]
                dt = max(now - t0, 1e-3)
                out[f"{d.name}_rx_bps"] = (rx - rx0) * 8 / dt
                out[f"{d.name}_tx_bps"] = (tx - tx0) * 8 / dt
            self.prev[d.name] = (now, rx, tx)
        return out
