"""Render a validated config (plus live engine state) into an nftables ruleset.

The output replaces Bulwark's own tables atomically (`nft -f`), leaving any
other tables on the system alone.
"""
from __future__ import annotations

import ipaddress
from typing import Iterable

from .netconfig import l3_interfaces

TABLE = "bulwark"
NAT_TABLE = "bulwark_nat"
LOG_DROP = "BULWARK_DROP: "
LOG_FWD = "BULWARK_FWD_DROP: "
LOG_INTEL = "BULWARK_INTEL_OUT: "


def _q(names: Iterable[str]) -> str:
    return "{ " + ", ".join(f'"{n}"' for n in names) + " }"


def _split(nets: Iterable[str]) -> tuple[list[str], list[str]]:
    v4, v6 = [], []
    for n in nets:
        (v4 if ipaddress.ip_network(n, strict=False).version == 4 else v6).append(str(n))
    return v4, v6


def _set(name: str, typ: str, flags: str, elems: list[str], extra: str = "") -> str:
    body = f"    set {name} {{\n        type {typ}; flags {flags};{extra}\n"
    if elems:
        body += "        elements = { " + ", ".join(elems) + " }\n"
    return body + "    }\n"


def _iface_match(direction: str, which: str, cfg: dict) -> str:
    if which == "any":
        return ""
    wan, lan = l3_interfaces(cfg)
    names = {"wan": wan, "lan": lan}.get(which, [which])
    return f"{direction}name {_q(names)} " if names else None


def render(cfg: dict, blocks: Iterable[tuple[str, int]] = (),
           intel: Iterable[str] = ()) -> str:
    """blocks: (ip, remaining_seconds) of active engine blocks.
    intel: threat-intel networks (already filtered by threatintel.sanitize)."""
    i, m = cfg["interfaces"], cfg["management"]
    wan, lan = l3_interfaces(cfg)
    allow4, allow6 = _split(cfg["engine"]["allowlist"] + m["allow_from"])
    mgmt4, mgmt6 = _split(m["allow_from"])
    intel4, intel6 = _split(intel)
    b4, b6 = [], []
    for ip, ttl in blocks:
        ttl = max(1, int(ttl))
        (b4 if ipaddress.ip_address(ip).version == 4 else b6).append(f"{ip} timeout {ttl}s")

    L = [f"table inet {TABLE}", f"delete table inet {TABLE}", f"table inet {TABLE} {{"]
    L.append(_set("allow_v4", "ipv4_addr", "interval", allow4, " auto-merge;"))
    L.append(_set("allow_v6", "ipv6_addr", "interval", allow6, " auto-merge;"))
    L.append(_set("mgmt_v4", "ipv4_addr", "interval", mgmt4, " auto-merge;"))
    L.append(_set("mgmt_v6", "ipv6_addr", "interval", mgmt6, " auto-merge;"))
    L.append(_set("block_v4", "ipv4_addr", "timeout", b4))
    L.append(_set("block_v6", "ipv6_addr", "timeout", b6))
    L.append(_set("intel_v4", "ipv4_addr", "interval", intel4, " auto-merge;"))
    L.append(_set("intel_v6", "ipv6_addr", "interval", intel6, " auto-merge;"))
    for n, r in enumerate(cfg["ratelimit"]):
        for fam in ("v4", "v6"):
            typ = "ipv4_addr" if fam == "v4" else "ipv6_addr"
            L.append(f"    set rl{n}_{fam} {{\n        type {typ}; flags dynamic, timeout; timeout 10m; size 65535;\n    }}\n")

    ports = "{ " + ", ".join(str(p) for p in m["ports"]) + " }"
    drop_blocked = [
        "        ip saddr != @allow_v4 ip saddr @block_v4 counter drop",
        "        ip6 saddr != @allow_v6 ip6 saddr @block_v6 counter drop",
        "        ip saddr != @allow_v4 ip saddr @intel_v4 counter drop",
        "        ip6 saddr != @allow_v6 ip6 saddr @intel_v6 counter drop",
    ]
    icmp = [
        "        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, "
        "nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query } accept",
        "        icmpv6 type echo-request limit rate 10/second accept",
        "        icmp type { destination-unreachable, time-exceeded, parameter-problem } accept",
        "        icmp type echo-request limit rate 10/second accept",
    ]

    # ---- input ----
    L += ["    chain input {", "        type filter hook input priority filter; policy drop;",
          '        iif "lo" accept',
          "        ct state invalid counter drop",
          # Anti-lockout: management hosts reach SSH/GUI before any AI block applies.
          f"        ip saddr @mgmt_v4 tcp dport {ports} accept",
          f"        ip6 saddr @mgmt_v6 tcp dport {ports} accept"]
    L += drop_blocked
    L.append("        ct state established,related accept")
    L += icmp
    if lan:
        L += [f"        iifname {_q(lan)} udp dport {{ 53, 67, 123, 547 }} accept",
              f"        iifname {_q(lan)} tcp dport 53 accept"]
    if wan:
        L += [f"        iifname {_q(wan)} udp sport 67 udp dport 68 accept",
              f"        iifname {_q(wan)} udp sport 547 udp dport 546 accept"]
    for n, r in enumerate(cfg["ratelimit"]):
        im = _iface_match("iif", r["iface"], cfg)
        if im is None:
            continue
        L += [f"        {im}{r['proto']} dport {r['port']} ct state new "
              f"add @rl{n}_v4 {{ ip saddr limit rate over {r['rate']} }} counter drop",
              f"        {im}{r['proto']} dport {r['port']} ct state new "
              f"add @rl{n}_v6 {{ ip6 saddr limit rate over {r['rate']} }} counter drop"]
    for r in cfg["allow"]:
        im = _iface_match("iif", r["iface"], cfg)
        if im is None:
            continue
        src = ""
        if r["from"] != "any":
            fam = "ip" if ipaddress.ip_network(r["from"]).version == 4 else "ip6"
            src = f"{fam} saddr {r['from']} "
        cm = f' comment "{r["comment"]}"' if r["comment"] else ""
        L.append(f"        {im}{src}{r['proto']} dport {r['port']} accept{cm}")
    L += [f'        limit rate 50/second burst 100 packets log prefix "{LOG_DROP}" level info',
          "        counter drop", "    }"]

    # ---- forward ----
    L += ["    chain forward {", "        type filter hook forward priority filter; policy drop;",
          "        ct state invalid counter drop"]
    L += drop_blocked
    L += [f'        ip daddr @intel_v4 limit rate 10/second log prefix "{LOG_INTEL}" level warn',
          "        ip daddr @intel_v4 counter drop",
          f'        ip6 daddr @intel_v6 limit rate 10/second log prefix "{LOG_INTEL}" level warn',
          "        ip6 daddr @intel_v6 counter drop",
          "        ct state established,related accept",
          "        ct status dnat accept",
          "        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept"]
    if lan and wan:
        L.append(f"        iifname {_q(lan)} oifname {_q(wan)} accept")
    if lan and i["inter_lan"]:
        L.append(f"        iifname {_q(lan)} oifname {_q(lan)} accept")
    L += [f'        limit rate 20/second burst 50 packets log prefix "{LOG_FWD}" level info',
          "        counter drop", "    }"]

    if wan and i["mss_clamp"]:
        L += ["    chain mangle_forward {", "        type filter hook forward priority mangle; policy accept;",
              f"        oifname {_q(wan)} tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu",
              "    }"]
    L += ["    chain output {", "        type filter hook output priority filter; policy accept;", "    }", "}"]

    # ---- IPv4 NAT ----
    if wan:
        L += [f"table ip {NAT_TABLE}", f"delete table ip {NAT_TABLE}", f"table ip {NAT_TABLE} {{",
              "    chain prerouting {", "        type nat hook prerouting priority dstnat; policy accept;"]
        for r in cfg["forward"]:
            cm = f' comment "{r["comment"]}"' if r["comment"] else ""
            L.append(f"        iifname {_q(wan)} {r['proto']} dport {r['port']} "
                     f"dnat to {r['to']}:{r['to_port']}{cm}")
        L += ["    }", "    chain postrouting {",
              "        type nat hook postrouting priority srcnat; policy accept;",
              f"        oifname {_q(wan)} masquerade", "    }", "}"]
    return "\n".join(L) + "\n"


def failsafe(cfg: dict) -> str:
    """Minimal ruleset used if the real one fails to load: keep management
    access from the LAN, drop everything else inbound, forward nothing."""
    mgmt4, mgmt6 = _split(cfg["management"]["allow_from"])
    ports = "{ " + ", ".join(str(p) for p in cfg["management"]["ports"]) + " }"
    L = [f"table inet {TABLE}", f"delete table inet {TABLE}", f"table inet {TABLE} {{",
         "    chain input {", "        type filter hook input priority filter; policy drop;",
         '        iif "lo" accept', "        ct state established,related accept",
         "        meta l4proto ipv6-icmp accept"]
    if mgmt4:
        L.append(f"        ip saddr {{ {', '.join(mgmt4)} }} tcp dport {ports} accept")
    if mgmt6:
        L.append(f"        ip6 saddr {{ {', '.join(mgmt6)} }} tcp dport {ports} accept")
    lan = l3_interfaces(cfg)[1]
    if lan:
        L.append(f"        iifname {_q(lan)} udp dport {{ 53, 67 }} accept")
    L += ["    }", "    chain forward {", "        type filter hook forward priority filter; policy drop;",
          "    }", "}"]
    return "\n".join(L) + "\n"
