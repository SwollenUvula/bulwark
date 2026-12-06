"""bulwarkctl: command-line control.

Local commands (no daemon needed): hw, render, check, tune-plan, passwd
Daemon commands (via root-only socket): status, proposals, approve, reject,
blocks, block, unblock, mode, confirm, intel, findings, persist
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
from pathlib import Path

from . import config, hardware, ruleset, tuning
from .daemon import CONTROL_SOCKET


def call(cmd: str, **args) -> dict:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(CONTROL_SOCKET)
    except OSError as e:
        sys.exit(f"cannot reach bulwarkd at {CONTROL_SOCKET}: {e} (is it running? are you root?)")
    s.sendall((json.dumps({"cmd": cmd, "args": args}) + "\n").encode())
    data = b""
    while not data.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    return json.loads(data)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bulwarkctl")
    ap.add_argument("-c", "--config", default=str(config.DEFAULT_PATH))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("hw", help="show detected hardware")
    sub.add_parser("render", help="print the nftables ruleset for the config")
    sub.add_parser("check", help="validate config and ruleset (nft -c)")
    sub.add_parser("tune-plan", help="show hardware tuning that would be applied")
    sub.add_parser("passwd", help="set the web GUI admin password")
    for c in ("status", "proposals", "blocks", "findings", "confirm", "persist"):
        sub.add_parser(c)
    for c in ("approve", "reject"):
        sub.add_parser(c).add_argument("id", type=int)
    b = sub.add_parser("block")
    b.add_argument("ip")
    b.add_argument("--ttl", default="1h")
    sub.add_parser("unblock").add_argument("ip")
    sub.add_parser("mode").add_argument("mode", choices=config.MODES)
    sub.add_parser("intel", help="refresh threat-intel feeds now")
    a = ap.parse_args(argv)

    if a.cmd == "hw":
        inv = hardware.inventory()
        print(f"{inv.arch}  {inv.cpu_model}  ({inv.cpu_count} cores, {inv.ram_mb} MB RAM)")
        print(f"board: {inv.board_vendor} {inv.board_name}")
        for n in inv.nics:
            sp = f"{n.speed_mbps} Mb/s" if n.speed_mbps else "-"
            print(f"  {n.name:<12} {n.vendor:<18} {n.driver:<14} {n.bus:<8} {sp:<10} "
                  f"{'wifi ' if n.wireless else ''}{'link' if n.link else 'no-link'}")
        for p in inv.unsupported_nics:
            print(f"  !! network card {p} has no driver")
        for g in inv.gpus:
            print(f"  GPU {g.vendor} {g.pci_id} driver={g.driver or 'none'} compute={g.compute} ready={g.ready}")
        return
    if a.cmd in ("render", "check", "tune-plan"):
        cfg = config.load(a.config)
        if a.cmd == "tune-plan":
            for act in tuning.plan(hardware.inventory(), cfg):
                print(f"{act.kind:<8} {act.target:<50} {act.value}  # {act.why}")
            return
        text = ruleset.render(cfg)
        if a.cmd == "render":
            print(text, end="")
            return
        from .nft import Nft
        Nft().check(text)
        print("config and ruleset OK")
        return
    if a.cmd == "passwd":
        import getpass
        from .webui import set_password
        pw = getpass.getpass("New admin password: ")
        if pw != getpass.getpass("Repeat: "):
            sys.exit("passwords differ")
        set_password(pw, Path(a.config).parent / "admin.hash")
        print("password set")
        return

    args = {k: v for k, v in vars(a).items() if k not in ("cmd", "config")}
    cmd = {"mode": "set_mode", "intel": "refresh_intel"}.get(a.cmd, a.cmd)
    print(json.dumps(call(cmd, **args), indent=2, default=str))


if __name__ == "__main__":
    main()
