"""The adaptive engine: turns findings into actions, inside hard guardrails.

Modes
  observe  - record findings only; never change anything
  suggest  - every action becomes a proposal a human approves in the GUI/CLI
  auto     - high-confidence temporary blocks are applied automatically;
             structural changes (new rules, tuning) are still proposals

Guardrails (enforced here, whatever produced the finding: built-in
detectors, the GPU model or the LLM analyst)
  - never block allowlisted, management, loopback, link-local, multicast or
    the firewall's own addresses; private ranges only if explicitly enabled
  - every automatic block has a TTL (escalating for repeat offenders, capped)
  - global action rate limit and a cap on concurrent blocks
  - kill switch: switching to observe stops all automatic action at once
  - every decision is written to an append-only audit log
"""
from __future__ import annotations

import ipaddress
import itertools
import json
import logging
import math
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Protocol

from .config import parse_duration
from .detectors import Finding

log = logging.getLogger("bulwark.engine")


class Actuator(Protocol):
    def block(self, ip: str, ttl: int) -> None: ...
    def unblock(self, ip: str) -> None: ...
    def add_ratelimit(self, rule: dict) -> None: ...
    def set_sysctl(self, key: str, value: str) -> None: ...


@dataclass
class Proposal:
    id: int
    kind: str                # block | ratelimit | tune
    target: str
    params: dict
    reason: str
    confidence: float
    source: str = "builtin"
    created: float = field(default_factory=time.time)
    status: str = "pending"  # pending | applied | rejected | expired

    def to_dict(self) -> dict:
        return asdict(self)


class Audit:
    def __init__(self, path: Path | None):
        self.path = Path(path) if path else None
        self.recent: deque = deque(maxlen=500)
        self.listeners: list = []      # e.g. the phone-alert relay

    def write(self, event: str, **data) -> None:
        rec = {"ts": round(time.time(), 3), "event": event, **data}
        self.recent.append(rec)
        for fn in self.listeners:
            try:
                fn(rec)
            except Exception:          # a listener must never break auditing
                logging.getLogger("bulwark.audit").exception("audit listener failed")
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a") as f:
                f.write(json.dumps(rec, default=str) + "\n")


class Guardrails:
    TUNABLE = {  # sysctls the engine may propose, with allowed ranges
        "net.netfilter.nf_conntrack_max": (65536, 16_777_216),
        "net.ipv4.tcp_syncookies": (1, 1),
        "net.ipv4.tcp_max_syn_backlog": (1024, 262144),
    }

    def __init__(self, cfg: dict, own_addresses: list[str] = ()):
        e = cfg["engine"]
        self.protected = [ipaddress.ip_network(n, strict=False)
                          for n in e["allowlist"] + cfg["management"]["allow_from"]]
        self.own = {ipaddress.ip_address(a.split("/")[0]) for a in own_addresses}
        self.allow_private = e["allow_private_blocks"]
        self.max_blocks = e["max_active_blocks"]
        self.max_rate = e["max_actions_per_minute"]
        self.actions: deque = deque()

    def check_block(self, ip: str, active: int) -> tuple[bool, str]:
        if "/" in ip:
            return self._check_net(ip, active)
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False, "not an IP address"
        if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
            return False, "special-purpose address"
        if a in self.own:
            return False, "firewall's own address"
        if any(a in n for n in self.protected if n.version == a.version):
            return False, "allowlisted / management address"
        if a.is_private and not self.allow_private:
            return False, "private address (enable engine.allow_private_blocks to allow)"
        if active >= self.max_blocks:
            return False, f"block cap reached ({self.max_blocks})"
        return True, "ok"

    def _check_net(self, target: str, active: int) -> tuple[bool, str]:
        """Network-range blocks (used against distributed floods): only small public ranges."""
        try:
            n = ipaddress.ip_network(target, strict=True)
        except ValueError:
            return False, "not a network"
        if n.prefixlen < (24 if n.version == 4 else 48):
            return False, "range too large to block automatically"
        if not n.is_global:
            return False, "private or special-purpose range"
        if any(a in n for a in self.own if a.version == n.version):
            return False, "contains the firewall's own address"
        if any(n.overlaps(p) for p in self.protected if p.version == n.version):
            return False, "overlaps an allowlisted / management range"
        if active >= self.max_blocks:
            return False, f"block cap reached ({self.max_blocks})"
        return True, "ok"

    def take_token(self, now: float) -> bool:
        while self.actions and self.actions[0] < now - 60:
            self.actions.popleft()
        if len(self.actions) >= self.max_rate:
            return False
        self.actions.append(now)
        return True

    def check_tune(self, key: str, value: str) -> bool:
        if key not in self.TUNABLE:
            return False
        lo, hi = self.TUNABLE[key]
        try:
            return lo <= int(value) <= hi
        except ValueError:
            return False


class Engine:
    def __init__(self, cfg: dict, actuator: Actuator, audit: Audit, own_addresses=()):
        self.cfg = cfg
        self.act = actuator
        self.audit = audit
        self.guard = Guardrails(cfg, own_addresses)
        e = cfg["engine"]
        self.half_life = e["score_half_life"]
        self.threshold = e["block_threshold"]
        self.auto_conf = e["auto_min_confidence"]
        self.base_ttl = parse_duration(e["block_ttl"])
        self.max_ttl = parse_duration(e["max_block_ttl"])
        self.scores: dict[str, tuple[float, float, float]] = {}  # ip -> (score, ts, max_conf)
        self.offences: dict[str, int] = {}
        self.blocks: dict[str, float] = {}                         # ip -> expiry
        self.proposals: dict[int, Proposal] = {}
        self.findings: deque = deque(maxlen=1000)
        self._ids = itertools.count(1)
        dd = cfg.get("ddos", {})
        self.subnet_after = dd.get("subnet_block_after", 8) if dd.get("enabled", True) else 0

    @property
    def mode(self) -> str:
        return self.cfg["system"]["mode"]

    # ---- reputation ----
    def _decayed(self, ip: str, now: float) -> tuple[float, float]:
        s, ts, conf = self.scores.get(ip, (0.0, now, 0.0))
        return s * math.pow(0.5, (now - ts) / self.half_life), conf

    def ingest(self, f: Finding, now: float | None = None) -> None:
        now = now or f.ts
        self.findings.append(f)
        self.audit.write("finding", **f.to_dict())
        if self.mode == "observe" or not f.src:
            return
        score, conf = self._decayed(f.src, now)
        score += 2.0 * f.severity * f.confidence
        conf = max(conf, f.confidence)
        self.scores[f.src] = (score, now, conf)
        if score >= self.threshold and f.src not in self.blocks:
            self._decide_block(f.src, conf, f"{f.kind}: {f.detail}", f.source, now)

    def ttl_for(self, ip: str) -> int:
        n = self.offences.get(ip, 0)
        return int(min(self.max_ttl, self.base_ttl * (4 ** n)))

    def _decide_block(self, ip: str, conf: float, reason: str, source: str, now: float) -> None:
        ok, why = self.guard.check_block(ip, len(self.blocks))
        if not ok:
            self.audit.write("block_refused", ip=ip, reason=why, cause=reason)
            return
        ttl = self.ttl_for(ip)
        # Auto-apply only built-in/GPU findings with high confidence. LLM output
        # is advisory: it always needs a human click.
        if self.mode == "auto" and conf >= self.auto_conf and source != "llm-analyst":
            if self.guard.take_token(now):
                self._block(ip, ttl, reason, now, auto=True)
                return
            self.audit.write("rate_limited", ip=ip)
        if not any(p.target == ip and p.status == "pending" for p in self.proposals.values()):
            self.propose("block", ip, {"ttl": ttl}, reason, conf, source, now)

    def _block(self, ip: str, ttl: int, reason: str, now: float, auto: bool) -> None:
        self.act.block(ip, ttl)
        self.blocks[ip] = now + ttl
        self.offences[ip] = self.offences.get(ip, 0) + 1
        self.scores.pop(ip, None)
        for p in self.proposals.values():   # an earlier suggestion for this IP is now moot
            if p.kind == "block" and p.target == ip and p.status == "pending":
                p.status = "applied"
        self.audit.write("block", ip=ip, ttl=ttl, reason=reason, auto=auto)
        log.warning("blocked %s for %ss (%s)", ip, ttl, reason)
        if auto:
            self._maybe_block_range(ip, now)

    def _maybe_block_range(self, ip: str, now: float) -> None:
        """Many attackers from one /24 (v4) or /48 (v6): block the whole range in one go."""
        if not self.subnet_after or "/" in ip:
            return
        a = ipaddress.ip_address(ip)
        net = ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 48}", strict=False)
        key = str(net)
        if key in self.blocks:
            return
        members = [b for b in self.blocks if "/" not in b and ipaddress.ip_address(b) in net]
        if len(members) < self.subnet_after:
            return
        ok, why = self.guard.check_block(key, len(self.blocks))
        if not ok:
            return
        if self.guard.take_token(now):
            ttl = max(int(self.blocks[m] - now) for m in members)
            self._block(key, ttl, f"{len(members)} attacking addresses in {key}", now, auto=True)

    # ---- proposals ----
    def propose(self, kind: str, target: str, params: dict, reason: str, conf: float,
                source: str = "builtin", now: float | None = None) -> Proposal | None:
        if self.mode == "observe":
            return None
        for p in self.proposals.values():
            if p.status == "pending" and p.kind == kind and p.target == target:
                return p
        p = Proposal(next(self._ids), kind, target, params, reason, round(conf, 3), source,
                     now or time.time())
        self.proposals[p.id] = p
        self.audit.write("proposal", **p.to_dict())
        return p

    def approve(self, pid: int, now: float | None = None) -> tuple[bool, str]:
        now = now or time.time()
        p = self.proposals.get(pid)
        if not p or p.status != "pending":
            return False, "no such pending proposal"
        if p.kind == "block":
            ok, why = self.guard.check_block(p.target, len(self.blocks))
            if not ok:
                return False, why
            self._block(p.target, int(p.params["ttl"]), p.reason + " (approved)", now, auto=False)
        elif p.kind == "ratelimit":
            self.act.add_ratelimit(p.params)
        elif p.kind == "tune":
            if not self.guard.check_tune(p.target, str(p.params["value"])):
                return False, "value outside safe range"
            self.act.set_sysctl(p.target, str(p.params["value"]))
        else:
            return False, f"unknown proposal kind {p.kind}"
        p.status = "applied"
        self.audit.write("approved", id=pid)
        return True, "applied"

    def reject(self, pid: int) -> bool:
        p = self.proposals.get(pid)
        if not p or p.status != "pending":
            return False
        p.status = "rejected"
        self.audit.write("rejected", id=pid)
        return True

    # ---- manual control ----
    def manual_block(self, ip: str, ttl: int, now: float | None = None) -> tuple[bool, str]:
        ok, why = self.guard.check_block(ip, len(self.blocks))
        if not ok:
            return False, why
        self._block(ip, ttl, "manual", now or time.time(), auto=False)
        return True, "blocked"

    def unblock(self, ip: str) -> bool:
        if ip not in self.blocks:
            return False
        del self.blocks[ip]
        self.act.unblock(ip)
        self.audit.write("unblock", ip=ip)
        return True

    # ---- periodic ----
    def tick(self, now: float | None = None) -> None:
        now = now or time.time()
        for ip in [ip for ip, exp in self.blocks.items() if exp <= now]:
            del self.blocks[ip]          # nftables expires the element itself
            self.audit.write("expired", ip=ip)
        for ip in [ip for ip in self.scores if self._decayed(ip, now)[0] < 0.01]:
            del self.scores[ip]
        for p in self.proposals.values():
            if p.status == "pending" and now - p.created > 86400:
                p.status = "expired"

    def active_blocks(self, now: float | None = None) -> list[tuple[str, int]]:
        now = now or time.time()
        return [(ip, int(exp - now)) for ip, exp in self.blocks.items() if exp > now]

    def to_state(self) -> dict:
        return {"blocks": self.blocks, "offences": self.offences}

    def load_state(self, data: dict) -> None:
        now = time.time()
        self.blocks = {ip: exp for ip, exp in data.get("blocks", {}).items() if exp > now}
        self.offences = dict(data.get("offences", {}))
