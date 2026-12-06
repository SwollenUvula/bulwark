"""Threat-intelligence blocklist feeds.

Feeds are plain-text lists of IPs/CIDRs (one per line, `#` or `;` comments).
Everything is sanitised before it can reach the firewall: private, reserved,
and allowlisted ranges are removed, so a bad or compromised feed cannot block
your own LAN or management hosts.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import urllib.request

log = logging.getLogger("bulwark.intel")
MAX_BYTES = 32 * 1024 * 1024


def parse(text: str) -> list[ipaddress._BaseNetwork]:
    out = []
    for line in text.splitlines():
        tok = re.split(r"[\s;#]", line.strip(), maxsplit=1)[0]
        if not tok:
            continue
        try:
            out.append(ipaddress.ip_network(tok, strict=False))
        except ValueError:
            continue
    return out


def _unsafe(net: ipaddress._BaseNetwork) -> bool:
    return (net.is_private or net.is_loopback or net.is_link_local or net.is_multicast
            or net.is_reserved or net.is_unspecified
            or (net.version == 4 and net.prefixlen < 8)
            or (net.version == 6 and net.prefixlen < 16))


def sanitize(nets, protected: list[str], max_entries: int) -> list[str]:
    prot = [ipaddress.ip_network(p, strict=False) for p in protected]
    keep = []
    dropped = 0
    for n in nets:
        if _unsafe(n) or any(n.version == p.version and n.overlaps(p) for p in prot):
            dropped += 1
            continue
        keep.append(n)
    v4 = list(ipaddress.collapse_addresses(n for n in keep if n.version == 4))
    v6 = list(ipaddress.collapse_addresses(n for n in keep if n.version == 6))
    result = [str(n) for n in v4 + v6]
    if dropped:
        log.info("threat intel: removed %d unsafe/protected entries", dropped)
    if len(result) > max_entries:
        log.warning("threat intel: truncating %d entries to %d", len(result), max_entries)
        result = result[:max_entries]
    return result


def fetch(url: str, timeout: int = 30) -> str:
    if not url.startswith("https://"):
        raise ValueError("feeds must be https")
    req = urllib.request.Request(url, headers={"User-Agent": "bulwark-firewall/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"feed too large: {url}")
    return data.decode("utf-8", "replace")


def refresh(cfg: dict) -> list[str]:
    t = cfg["threatintel"]
    nets = []
    for url in t["feeds"]:
        try:
            nets += parse(fetch(url))
        except Exception as e:  # one dead feed must not stop the others
            log.warning("feed %s failed: %s", url, e)
    protected = cfg["engine"]["allowlist"] + cfg["management"]["allow_from"]
    return sanitize(nets, protected, t["max_entries"])
