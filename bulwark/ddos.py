"""DDoS shield controller.

The filtering itself lives in the kernel (see ruleset.py: a pre-conntrack `shield_raw`
chain plus per-source limits on new flows). This module watches the shield's drop
counters, decides when the network is under attack, and tightens or relaxes the
limits. Like everything the engine does, it is temporary, logged and reversible.
"""
from __future__ import annotations

import json
import logging
import subprocess
from collections import deque

from . import config
from .netconfig import l3_interfaces
from .ruleset import SHIELD_COUNTERS

log = logging.getLogger("bulwark.ddos")

LABELS = {
    "spoofed": "Faked (spoofed) source addresses",
    "early_block": "Already-blocked or known-bad sources",
    "bad_flags": "Malformed TCP packets",
    "syn_flood": "Connection floods (SYN, per source)",
    "udp_flood": "UDP floods (per source)",
    "conn_limit": "Too many open connections (per source)",
}


def wan_networks(cfg: dict) -> list[str]:
    """Networks directly on the WAN link (e.g. the upstream router's LAN when double-NATed).
    Their addresses look 'private' but are legitimate there, so anti-spoofing must spare them."""
    wan, _ = l3_interfaces(cfg)
    try:
        out = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=5).stdout
        data = json.loads(out or "[]")
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    nets = []
    for i in data:
        if i.get("ifname") in wan:
            for a in i.get("addr_info", []):
                if a.get("local") and a.get("prefixlen") is not None:
                    nets.append(f"{a['local']}/{a['prefixlen']}")
    return nets


class Shield:
    def __init__(self, daemon):
        self.d = daemon
        self.attack = False
        self.attack_since = 0.0
        self.last_loud = 0.0
        self.prev: dict[str, tuple[int, int]] | None = None
        self.prev_t = 0.0
        self.rates: dict[str, float] = {c: 0.0 for c in SHIELD_COUNTERS}
        self.totals: dict[str, int] = {c: 0 for c in SHIELD_COUNTERS}
        self.history: deque = deque(maxlen=90)       # (ts, total drops/s) for the sparkline
        self.peak = 0.0
        self.error = ""

    @property
    def cfg(self) -> dict:
        return self.d.cfg["ddos"]

    @property
    def armed(self) -> bool:
        wan, _ = l3_interfaces(self.d.cfg)
        return bool(self.cfg["enabled"] and wan)

    def update(self, now: float, counters: dict[str, tuple[int, int]] | None = None) -> str | None:
        """Feed the latest counters; returns "attack" or "calm" when the mode changes."""
        if not self.armed:
            return self._set_calm(now) if self.attack else None
        if counters is None:
            try:
                counters = self.d.nft.counters()
            except Exception as ex:          # table reloading, nft missing in dev…
                if not self.error:
                    log.warning("shield counters unavailable: %s", ex)
                self.error = str(ex)[:200]
                return None
            self.error = ""
        if self.prev is not None and now > self.prev_t:
            dt = now - self.prev_t
            for c in SHIELD_COUNTERS:
                cur, old = counters.get(c, (0, 0))[0], self.prev.get(c, (0, 0))[0]
                delta = cur - old if cur >= old else cur        # counters reset when the table is replaced
                self.rates[c] = delta / dt
                self.totals[c] += delta
        self.prev, self.prev_t = counters, now
        total = sum(self.rates.values())
        self.history.append((round(now), round(total, 1)))
        self.peak = max(self.peak, total)
        loud = total >= self.cfg["attack_drop_pps"]
        if loud:
            self.last_loud = now
            if not self.attack:
                self.attack, self.attack_since = True, now
                return "attack"
        elif self.attack and now - self.last_loud >= config.parse_duration(self.cfg["calm_after"]) \
                and total < self.cfg["attack_drop_pps"] / 4:
            return self._set_calm(now)
        return None

    def _set_calm(self, now: float) -> str:
        self.attack = False
        return "calm"

    def top_kind(self) -> str:
        c = max(self.rates, key=self.rates.get)
        return LABELS[c] if self.rates[c] > 0 else ""

    def status(self) -> dict:
        dd = self.cfg
        div = dd["attack_factor"] if self.attack else 1
        return {
            "armed": self.armed, "attack": self.attack, "error": self.error, "attack_since": self.attack_since,
            "drop_pps": round(sum(self.rates.values()), 1), "peak_pps": round(self.peak, 1),
            "layers": [{"name": c, "label": LABELS[c], "pps": round(self.rates[c], 1), "total": self.totals[c]}
                       for c in SHIELD_COUNTERS],
            "limits": {"syn_per_source": max(5, dd["syn_per_source"] // div),
                       "udp_per_source": max(5, dd["udp_per_source"] // div),
                       "conn_per_source": max(20, dd["conn_per_source"] // div),
                       "attack_drop_pps": dd["attack_drop_pps"]},
            "history": list(self.history),
        }
