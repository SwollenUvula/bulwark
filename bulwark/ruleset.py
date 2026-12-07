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

# Sources that can never legitimately arrive from the internet (RFC 6890 and friends).
BOGONS_V4 = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
             "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
             "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"]
BOGONS_V6 = ["::1/128", "::ffff:0.0.0.0/96", "2001:db8::/32"]
# Shield drop counters, in the order the dashboard shows them.
SHIELD_COUNTERS = ["spoofed", "early_block", "bad_flags", "syn_flood", "udp_flood", "conn_limit"]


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


def is_net(target: str) -> bool:
    n = ipaddress.ip_network(target, strict=False)
    return n.prefixlen < n.max_prefixlen


def render(cfg: dict, blocks: Iterable[tuple[str, int]] = (),
           intel: Iterable[str] = (), shield: dict | None = None) -> str:
    """blocks: (ip or network, remaining_seconds) of active engine blocks.
    intel: threat-intel networks (already filtered by threatintel.sanitize).
    shield: {"attack": bool, "wan_nets": [networks on the WAN link]} for the DDoS shield."""
    i, m = cfg["interfaces"], cfg["management"]
    wan, lan = l3_interfaces(cfg)
    allow4, allow6 = _split(cfg["engine"]["allowlist"] + m["allow_from"])
    mgmt4, mgmt6 = _split(m["allow_from"])
    intel4, intel6 = _split(intel)
    b4, b6, n4, n6 = [], [], [], []
    for ip, ttl in blocks:
        ttl = max(1, int(ttl))
        v4 = ipaddress.ip_network(ip, strict=False).version == 4
        if is_net(ip):
            (n4 if v4 else n6).append(f"{ipaddress.ip_network(ip, strict=False)} timeout {ttl}s")
        else:
            (b4 if v4 else b6).append(f"{ip} timeout {ttl}s")
    dd = cfg["ddos"]
    shield = shield or {}
    sh_on = dd["enabled"] and bool(wan)
    div = dd["attack_factor"] if shield.get("attack") else 1
    syn_lim = max(5, dd["syn_per_source"] // div)
    udp_lim = max(5, dd["udp_per_source"] // div)
    conn_lim = max(20, dd["conn_per_source"] // div)
    wn4, wn6 = _split(str(ipaddress.ip_network(n, strict=False)) for n in shield.get("wan_nets", []))

    L = [f"table inet {TABLE}", f"delete table inet {TABLE}", f"table inet {TABLE} {{"]
    L.append(_set("allow_v4", "ipv4_addr", "interval", allow4, " auto-merge;"))
    L.append(_set("allow_v6", "ipv6_addr", "interval", allow6, " auto-merge;"))
    L.append(_set("mgmt_v4", "ipv4_addr", "interval", mgmt4, " auto-merge;"))
    L.append(_set("mgmt_v6", "ipv6_addr", "interval", mgmt6, " auto-merge;"))
    L.append(_set("block_v4", "ipv4_addr", "timeout", b4))
    L.append(_set("block_v6", "ipv6_addr", "timeout", b6))
    L.append(_set("blocknet_v4", "ipv4_addr", "interval, timeout", n4))
    L.append(_set("blocknet_v6", "ipv6_addr", "interval, timeout", n6))
    L.append(_set("intel_v4", "ipv4_addr", "interval", intel4, " auto-merge;"))
    L.append(_set("intel_v6", "ipv6_addr", "interval", intel6, " auto-merge;"))
    for n, r in enumerate(cfg["ratelimit"]):
        for fam in ("v4", "v6"):
            typ = "ipv4_addr" if fam == "v4" else "ipv6_addr"
            L.append(f"    set rl{n}_{fam} {{\n        type {typ}; flags dynamic, timeout; timeout 10m; size 65535;\n    }}\n")

    if sh_on:
        for c in SHIELD_COUNTERS:
            L.append(f"    counter {c} {{\n    }}\n")
        L.append(_set("bogon_v4", "ipv4_addr", "interval", BOGONS_V4, " auto-merge;"))
        L.append(_set("bogon_v6", "ipv6_addr", "interval", BOGONS_V6, " auto-merge;"))
        L.append(_set("wannet_v4", "ipv4_addr", "interval", wn4, " auto-merge;"))
        L.append(_set("wannet_v6", "ipv6_addr", "interval", wn6, " auto-merge;"))
        for fam, typ in (("v4", "ipv4_addr"), ("v6", "ipv6_addr")):
            L.append(f"    set syn_{fam} {{\n        type {typ}; flags dynamic, timeout; timeout 1m; size 262144;\n    }}\n")
            L.append(f"    set udp_{fam} {{\n        type {typ}; flags dynamic, timeout; timeout 1m; size 262144;\n    }}\n")
            L.append(f"    set conn_{fam} {{\n        type {typ}; flags dynamic; size 262144;\n    }}\n")

    ports = "{ " + ", ".join(str(p) for p in m["ports"]) + " }"
    drop_blocked = [
        "        ip saddr != @allow_v4 ip saddr @blocknet_v4 counter drop",
        "        ip6 saddr != @allow_v6 ip6 saddr @blocknet_v6 counter drop",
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

    # ---- DDoS shield, stage 1: before connection tracking (cheapest place to drop) ----
    if sh_on:
        W = _q(wan)
        L += ["    chain shield_raw {", "        type filter hook prerouting priority raw; policy accept;",
              f"        iifname != {W} accept"]
        if dd["antispoof"]:
            L += ['        ip saddr @bogon_v4 ip saddr != @allow_v4 ip saddr != @wannet_v4 counter name "spoofed" drop',
                  '        ip6 saddr @bogon_v6 ip6 saddr != @allow_v6 ip6 saddr != @wannet_v6 counter name "spoofed" drop']
        for fam, ipf in (("v4", "ip"), ("v6", "ip6")):
            for st in ("block", "blocknet", "intel"):
                L.append(f'        {ipf} saddr != @allow_{fam} {ipf} saddr @{st}_{fam} counter name "early_block" drop')
        L += ['        tcp flags & (fin | syn | rst | psh | ack | urg) == 0x0 counter name "bad_flags" drop',
              '        tcp flags & (fin | syn) == fin | syn counter name "bad_flags" drop',
              '        tcp flags & (syn | rst) == syn | rst counter name "bad_flags" drop',
              '        tcp flags & (fin | psh | urg) == fin | psh | urg counter name "bad_flags" drop',
              f"        tcp flags & (fin | syn | rst | ack) == syn ip saddr != @allow_v4 add @syn_v4 "
              f'{{ ip saddr limit rate over {syn_lim}/second burst {syn_lim * 2} packets }} counter name "syn_flood" drop',
              f"        tcp flags & (fin | syn | rst | ack) == syn ip6 saddr != @allow_v6 add @syn_v6 "
              f'{{ ip6 saddr limit rate over {syn_lim}/second burst {syn_lim * 2} packets }} counter name "syn_flood" drop',
              "    }"]
    # stage 2 (after conntrack): per-source limits on NEW flows only, so busy downloads are untouched
    shield_new = []
    if sh_on:
        W = _q(wan)
        shield_new = [
            f"        iifname {W} ct state new meta l4proto udp ip saddr != @allow_v4 add @udp_v4 "
            f'{{ ip saddr limit rate over {udp_lim}/second burst {udp_lim * 2} packets }} counter name "udp_flood" drop',
            f"        iifname {W} ct state new meta l4proto udp ip6 saddr != @allow_v6 add @udp_v6 "
            f'{{ ip6 saddr limit rate over {udp_lim}/second burst {udp_lim * 2} packets }} counter name "udp_flood" drop',
            f"        iifname {W} ct state new ip saddr != @allow_v4 add @conn_v4 "
            f'{{ ip saddr ct count over {conn_lim} }} counter name "conn_limit" drop',
            f"        iifname {W} ct state new ip6 saddr != @allow_v6 add @conn_v6 "
            f'{{ ip6 saddr ct count over {conn_lim} }} counter name "conn_limit" drop',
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
    L += shield_new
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
          "        ct state established,related accept"]
    L += shield_new
    L += ["        ct status dnat accept",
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
