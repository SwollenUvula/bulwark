"""Threat detectors and the self-learning traffic baseline.

Detectors turn raw events into Findings. Findings never change the firewall
directly: they go to the engine, which applies guardrails.
"""
from __future__ import annotations

import math
import time
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field

from .monitor import Event


@dataclass
class Finding:
    kind: str
    src: str | None
    severity: float          # 0..1, how bad if true
    confidence: float        # 0..1, how sure
    detail: str
    evidence: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)
    source: str = "builtin"  # builtin | gpu-model | llm-analyst

    def to_dict(self) -> dict:
        return asdict(self)


class _Window:
    """Per-key sliding window of (ts, value)."""

    def __init__(self, seconds: int):
        self.seconds = seconds
        self.data: dict[str, deque] = defaultdict(deque)

    def add(self, key: str, ts: float, value) -> deque:
        d = self.data[key]
        d.append((ts, value))
        while d and d[0][0] < ts - self.seconds:
            d.popleft()
        return d

    def prune(self, now: float) -> None:
        for k in [k for k, d in self.data.items() if not d or d[-1][0] < now - self.seconds]:
            del self.data[k]


def _should_report(reported: dict, key: str, ts: float, n: int, window: float) -> bool:
    """Report once per window, or again whenever the attack doubles in size."""
    last = reported.get(key)
    if last is None or last[0] < ts - window or n >= 2 * last[1]:
        reported[key] = (ts, n)
        return True
    return False


class PortScanDetector:
    """Many distinct destination ports (vertical) or hosts (horizontal) from one source."""

    def __init__(self, cfg: dict):
        d = cfg["detectors"]
        self.threshold = d["portscan_ports"]
        self.win = _Window(d["portscan_window"])
        self.reported: dict[str, tuple[float, int]] = {}

    def feed(self, ev: Event) -> Finding | None:
        if ev.kind not in ("drop", "fwd_drop") or not ev.dport:
            return None
        w = self.win.add(ev.src, ev.ts, (ev.dst, ev.dport))
        ports = {p for _, (_, p) in w}
        hosts = {h for _, (h, _) in w}
        n = max(len(ports), len(hosts))
        if n >= self.threshold and _should_report(self.reported, ev.src, ev.ts, n, self.win.seconds):
            kind = "vertical" if len(ports) >= len(hosts) else "horizontal"
            conf = min(0.99, 0.75 + 0.24 * (n - self.threshold) / max(self.threshold, 1))
            return Finding("port_scan", ev.src, 0.6, round(conf, 3),
                           f"{kind} scan: {len(ports)} ports / {len(hosts)} hosts in {self.win.seconds}s",
                           {"ports": sorted(ports)[:50], "hosts": len(hosts)}, ev.ts)
        return None


class BruteForceDetector:
    """Repeated new connections to authentication services."""

    def __init__(self, cfg: dict):
        d = cfg["detectors"]
        self.threshold = d["bruteforce_attempts"]
        self.ports = set(d["bruteforce_ports"])
        self.win = _Window(d["bruteforce_window"])
        self.reported: dict[str, tuple[float, int]] = {}
        self.per_port_sources: dict[int, _Window] = defaultdict(lambda: _Window(600))

    def feed(self, ev: Event) -> Finding | None:
        if ev.dport not in self.ports or ev.kind not in ("new", "drop"):
            return None
        if ev.kind == "new":   # only services that are actually open need a new rate limit
            self.per_port_sources[ev.dport].add(str(ev.dport), ev.ts, ev.src)
        w = self.win.add(f"{ev.src}|{ev.dport}", ev.ts, 1)
        if len(w) >= self.threshold and _should_report(self.reported, ev.src, ev.ts, len(w), self.win.seconds):
            conf = min(0.98, 0.7 + 0.3 * (len(w) - self.threshold) / self.threshold)
            return Finding("brute_force", ev.src, 0.8, round(conf, 3),
                           f"{len(w)} connection attempts to port {ev.dport} in {self.win.seconds}s",
                           {"port": ev.dport, "attempts": len(w)}, ev.ts)
        return None

    def distributed(self, now: float, min_sources: int = 25) -> list[tuple[int, int]]:
        """Ports hit by many distinct sources (distributed brute force / botnet)."""
        out = []
        for port, w in self.per_port_sources.items():
            d = w.data.get(str(port), deque())
            srcs = {s for t, s in d if t >= now - 600}
            if len(srcs) >= min_sources:
                out.append((port, len(srcs)))
        return out


class FloodDetector:
    def __init__(self, cfg: dict):
        self.limit = cfg["detectors"]["flood_syn_per_sec"]
        self.win = _Window(5)
        self.reported: dict[str, float] = {}

    def feed(self, ev: Event) -> Finding | None:
        if not ev.syn:
            return None
        w = self.win.add(ev.src, ev.ts, 1)
        rate = len(w) / self.win.seconds
        if rate >= self.limit and self.reported.get(ev.src, 0) < ev.ts - 30:
            self.reported[ev.src] = ev.ts
            return Finding("syn_flood", ev.src, 0.9, 0.9, f"{rate:.0f} SYN/s from one source",
                           {"syn_per_sec": rate}, ev.ts)
        return None


class IntelHitDetector:
    """A LAN host talking to a known-bad address: possible compromise. Alert only."""

    def feed(self, ev: Event) -> Finding | None:
        if ev.kind != "intel_out":
            return None
        return Finding("intel_contact", None, 0.7, 0.8,
                       f"LAN host {ev.src} tried to reach blocklisted {ev.dst}:{ev.dport}",
                       {"lan_host": ev.src, "remote": ev.dst, "port": ev.dport}, ev.ts)


class SeasonalBaseline:
    """Learns what 'normal' looks like for each metric, per hour of day.

    Exponentially-weighted mean/variance (Welford-style). Anomalous samples are
    learned at a much slower rate so an attacker can't quickly teach the model
    that an attack is normal (baseline poisoning), while genuine, lasting
    changes in your traffic are still absorbed over time.
    """

    def __init__(self, alpha: float = 0.05, slow_alpha: float = 0.002, warmup: int = 30):
        self.alpha, self.slow_alpha, self.warmup = alpha, slow_alpha, warmup
        self.stats: dict[str, dict[str, list[float]]] = defaultdict(dict)  # metric -> bucket -> [mean, var, n]

    def _bucket(self, metric: str, hour: int) -> list[float] | None:
        b = self.stats[metric]
        h = b.get(str(hour))
        if h and h[2] >= self.warmup:
            return h
        g = b.get("all")
        return g if g and g[2] >= self.warmup else None

    def zscore(self, metric: str, value: float, hour: int) -> float | None:
        b = self._bucket(metric, hour)
        if not b:
            return None
        mean, var, _ = b
        return (value - mean) / math.sqrt(max(var, (0.05 * abs(mean)) ** 2, 1.0))

    def update(self, metric: str, value: float, hour: int, anomalous: bool = False) -> None:
        a = self.slow_alpha if anomalous else self.alpha
        for key in (str(hour), "all"):
            s = self.stats[metric].setdefault(key, [value, 0.0, 0])
            mean, var, n = s
            rate = max(a, 1.0 / (n + 1))      # fast start, then EWMA
            if anomalous and n >= self.warmup:
                rate = a
            diff = value - mean
            if n >= self.warmup:      # winsorise: one spike can't blow up the variance
                lim = 3 * math.sqrt(max(var, 1.0))
                diff = max(-lim, min(lim, diff))
            mean += rate * diff
            var = (1 - rate) * (var + rate * diff * diff)
            s[:] = [mean, var, n + 1]

    def to_dict(self) -> dict:
        return {"stats": self.stats}

    def load(self, data: dict) -> None:
        for m, buckets in data.get("stats", {}).items():
            self.stats[m] = {k: list(v) for k, v in buckets.items()}


class FeatureAggregator:
    """Rolls events up into one feature vector per engine interval."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.new = 0
        self.drops = 0
        self.srcs: Counter = Counter()
        self.ports: Counter = Counter()

    def feed(self, ev: Event):
        if ev.kind == "new":
            self.new += 1
        elif ev.kind in ("drop", "fwd_drop"):
            self.drops += 1
            self.ports[ev.dport] += 1
        self.srcs[ev.src] += 1

    def snapshot(self, counters: dict[str, float]) -> tuple[dict[str, float], Counter]:
        f = {"new_conns": float(self.new), "drops": float(self.drops),
             "unique_srcs": float(len(self.srcs)), **counters}
        srcs = self.srcs
        self.reset()
        return f, srcs
