"""Hardware-aware tuning: plans actions from the inventory, applies them.

Planning is pure (testable); applying runs sysfs writes and ethtool.
"""
from __future__ import annotations

import logging
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .hardware import Inventory

log = logging.getLogger("bulwark.tuning")

# Known driver problems and their standard workarounds.
QUIRKS = {
    "e1000e": (["-K", "{if}", "tso", "off", "gso", "off"],
               "e1000e 'Hardware Unit Hang' workaround (disable TSO/GSO)"),
    "r8169": (["-K", "{if}", "tso", "off"], "r8169 TSO stalls on some RTL8111 revisions"),
    "igc": (["--set-eee", "{if}", "eee", "off"], "i225/i226 link drops with EEE enabled"),
}


@dataclass
class Action:
    kind: str           # sysfs | ethtool | sysctl
    target: str
    value: str | list
    why: str


def conntrack_size(ram_mb: int) -> int:
    # ~300 bytes per entry; allow up to ~1/8 of RAM, within sane bounds.
    entries = ram_mb * 1024 * 1024 // 8 // 300
    return int(max(65536, min(4_194_304, 1 << (entries.bit_length() - 1))))


def plan(inv: Inventory, cfg: dict, ethtool_ring=None) -> list[Action]:
    t = cfg["tuning"]
    acts: list[Action] = []
    if not t["enabled"]:
        return acts
    if t["conntrack_auto"]:
        size = conntrack_size(inv.ram_mb)
        acts.append(Action("sysctl", "net.netfilter.nf_conntrack_max", str(size),
                           f"{inv.ram_mb} MB RAM -> {size} tracked connections"))
        acts.append(Action("sysfs", "/sys/module/nf_conntrack/parameters/hashsize", str(size // 4),
                           "conntrack hash buckets = max/4"))
    if cfg.get("ddos", {}).get("enabled"):
        for key, val, why in (
                ("net.ipv4.tcp_syncookies", "1", "SYN cookies: survive SYN floods without filling the backlog"),
                ("net.ipv4.tcp_max_syn_backlog", "8192", "larger half-open connection queue"),
                ("net.ipv4.tcp_synack_retries", "3", "give up on unanswered handshakes sooner"),
                ("net.ipv4.conf.all.rp_filter", "2", "drop packets with no route back to their source (anti-spoofing)"),
                ("net.ipv4.conf.default.rp_filter", "2", "same, for interfaces created later"),
                ("net.ipv4.icmp_ignore_bogus_error_responses", "1", "ignore bogus ICMP errors"),
                ("net.ipv4.conf.all.accept_source_route", "0", "refuse source-routed packets"),
                ("net.netfilter.nf_conntrack_tcp_timeout_syn_recv", "30", "forget half-open connections faster")):
            acts.append(Action("sysctl", key, val, why))
    for nic in inv.nics:
        acts.append(Action("ethtool", nic.name, ["-K", nic.name, "lro", "off"],
                           "LRO breaks packet forwarding on routers"))
        if t["rps_auto"] and nic.rx_queues == 1 and inv.cpu_count > 1:
            mask = format((1 << min(inv.cpu_count, 32)) - 1, "x")
            acts.append(Action("sysfs", f"/sys/class/net/{nic.name}/queues/rx-0/rps_cpus", mask,
                               f"{nic.name} has one RX queue: spread work over {inv.cpu_count} CPUs (RPS)"))
        if t["ring_auto"] and ethtool_ring:
            mx = ethtool_ring(nic.name)
            if mx:
                acts.append(Action("ethtool", nic.name, ["-G", nic.name, "rx", str(mx[0]), "tx", str(mx[1])],
                                   "maximise ring buffers to absorb bursts"))
        if t["quirks"] and nic.driver in QUIRKS:
            args, why = QUIRKS[nic.driver]
            acts.append(Action("ethtool", nic.name, [a.replace("{if}", nic.name) for a in args], why))
    return acts


def ring_max(iface: str) -> tuple[int, int] | None:
    if not shutil.which("ethtool"):
        return None
    p = subprocess.run(["ethtool", "-g", iface], capture_output=True, text=True)
    if p.returncode:
        return None
    pre = p.stdout.split("Current hardware settings")[0]
    rx = re.search(r"^RX:\s+(\d+)", pre, re.M)
    tx = re.search(r"^TX:\s+(\d+)", pre, re.M)
    return (int(rx.group(1)), int(tx.group(1))) if rx and tx else None


def apply(actions: list[Action], dry_run: bool = False) -> list[tuple[Action, str]]:
    results = []
    for a in actions:
        if dry_run:
            results.append((a, "dry-run"))
            continue
        try:
            if a.kind == "sysctl":
                Path("/proc/sys", a.target.replace(".", "/")).write_text(a.value)
            elif a.kind == "sysfs":
                Path(a.target).write_text(a.value)
            elif a.kind == "ethtool":
                p = subprocess.run(["ethtool", *a.value], capture_output=True, text=True)
                if p.returncode:
                    raise OSError(p.stderr.strip())
            results.append((a, "ok"))
        except OSError as e:
            # Unsupported features are normal across NICs; never fatal.
            log.info("tuning skipped (%s %s): %s", a.kind, a.target, e)
            results.append((a, f"skipped: {e}"))
    return results
