"""Configuration loading and validation.

All values that end up in nftables or shell commands are validated here, so
the renderers can trust them. Never bypass `load()`/`validate()`.
"""
from __future__ import annotations

import copy
import ipaddress
import re
import tomllib
from pathlib import Path
from typing import Any

DEFAULT_PATH = Path("/etc/bulwark/bulwark.toml")
STATE_DIR = Path("/var/lib/bulwark")

IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
RATE_RE = re.compile(r"^\d{1,6}/(second|minute|hour|day)$")
MODES = ("observe", "suggest", "auto")
PROTOS = ("tcp", "udp")

DEFAULTS: dict[str, Any] = {
    "system": {
        "hostname": "bulwark",
        "mode": "suggest",           # observe | suggest | auto
        "state_dir": str(STATE_DIR),
        "log_dir": "/var/log/bulwark",
        "configured": False,         # set True by the setup wizard
    },
    "interfaces": {
        "wan": [],                   # empty = auto-detect at boot
        "lan": [],
        "wan_mode": "dhcp",          # dhcp | static | pppoe
        "wan_address": "",           # CIDR when static
        "wan_gateway": "",
        "lan_address": "192.168.1.1/24",
        "dhcp_server": True,
        "dhcp_range": ["192.168.1.100", "192.168.1.250"],
        "inter_lan": True,           # allow traffic between LAN ports
        "mss_clamp": True,
    },
    "wifi": {
        "enabled": False,            # turn a Wi-Fi card into an access point on the LAN
        "iface": "",
        "ssid": "Bulwark",
        "passphrase": "",            # WPA2/WPA3, 8-63 characters
        "country": "US",
        "band": "2.4",               # 2.4 | 5
        "channel": 0,                # 0 = automatic
    },
    "management": {
        "allow_from": ["192.168.1.0/24"],
        "ports": [22, 80, 443],      # SSH, http->https redirect, GUI
        "gui_port": 443,
        "gui_bind": "",              # empty = LAN address
    },
    "allow": [],                     # [{proto, port, from, iface, comment}]
    "forward": [],                   # [{proto, port, to, to_port, comment}]
    "ratelimit": [],                 # [{proto, port, rate, iface}]
    "engine": {
        "enabled": True,
        "interval": 10,              # seconds per feature sample
        "auto_min_confidence": 0.85,
        "block_threshold": 1.0,
        "score_half_life": 600,
        "block_ttl": "1h",
        "max_block_ttl": "7d",
        "max_active_blocks": 5000,
        "max_actions_per_minute": 30,
        "allow_private_blocks": False,
        "allowlist": [],
        "anomaly_z": 4.0,
        "warmup_samples": 30,
    },
    "detectors": {
        "portscan_ports": 15,
        "portscan_window": 60,
        "bruteforce_attempts": 10,
        "bruteforce_window": 120,
        "bruteforce_ports": [21, 22, 23, 25, 110, 143, 445, 993, 995, 1433, 3306, 3389, 5432, 5900],
        "flood_syn_per_sec": 200,
    },
    "ddos": {                        # flood protection (see docs/DDOS.md)
        "enabled": True,
        "antispoof": True,           # drop internet packets claiming private/impossible sources
        "syn_per_source": 100,       # new TCP connections/s one internet address may open
        "udp_per_source": 500,       # new UDP flows/s one internet address may start
        "conn_per_source": 1000,     # connections one internet address may hold open
        "attack_drop_pps": 2000,     # shield drops/s that mean "under attack"
        "attack_factor": 4,          # under attack, per-source limits are divided by this
        "calm_after": "5m",          # quiet time before leaving attack mode
        "subnet_block_after": 8,     # blocked addresses in one /24 before blocking the /24 (4 under attack)
    },
    "geo": {                         # attack map: country lookup done on the box
        "enabled": True,
        "source": "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz",
        "refresh": "30d",
    },
    "threatintel": {
        "enabled": True,
        "refresh": "12h",
        "max_entries": 200000,
        "feeds": [
            "https://www.spamhaus.org/drop/drop.txt",
            "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        ],
    },
    "accel": {
        "gpu": "auto",               # auto | on | off
        "sidecar_url": "http://127.0.0.1:8471",
        "gpu_threshold": 0.9,
    },
    "analyst": {
        "enabled": False,
        "endpoint": "http://127.0.0.1:11434",   # Ollama / llama.cpp / vLLM
        "model": "llama3.1:8b",
        "interval": "5m",
        "allow_remote": False,       # keep traffic data on the box
    },
    "mobile": {                      # phone app (managed from the GUI's Phone tab)
        "enabled": False,
        "relay": "https://ntfy.sh",  # free, open-source relay; or your own ntfy server
        "topic": "",
        "key": "",                   # end-to-end key; only here and on the phone
        "token_hash": "",            # read-only token for live view on the LAN
        "snapshot_interval": "10m",
        "daily_limit": 200,          # stay under ntfy.sh's free limit (250/day)
    },
    "tuning": {
        "enabled": True,
        "conntrack_auto": True,
        "rps_auto": True,
        "ring_auto": True,
        "quirks": True,
    },
}


class ConfigError(ValueError):
    pass


def parse_duration(value: str | int) -> int:
    if isinstance(value, int):
        return value
    m = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", str(value))
    if not m:
        raise ConfigError(f"invalid duration: {value!r}")
    n, unit = int(m.group(1)), m.group(2) or "s"
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def _iface(name: str) -> str:
    if not isinstance(name, str) or not IFACE_RE.match(name):
        raise ConfigError(f"invalid interface name: {name!r}")
    return name


def _port(p: Any) -> int:
    if not isinstance(p, int) or not 1 <= p <= 65535:
        raise ConfigError(f"invalid port: {p!r}")
    return p


def _net(s: str) -> ipaddress._BaseNetwork:
    try:
        return ipaddress.ip_network(s, strict=False)
    except ValueError as e:
        raise ConfigError(f"invalid network {s!r}: {e}") from None


def _comment(s: Any) -> str:
    return re.sub(r"[^A-Za-z0-9 _.,:/()-]", "", str(s or ""))[:64]


def validate(cfg: dict) -> dict:
    s = cfg["system"]
    if s["mode"] not in MODES:
        raise ConfigError(f"system.mode must be one of {MODES}")
    if not re.fullmatch(r"[A-Za-z0-9-]{1,63}", s["hostname"]):
        raise ConfigError("invalid hostname")

    i = cfg["interfaces"]
    i["wan"] = [_iface(x) for x in i["wan"]]
    i["lan"] = [_iface(x) for x in i["lan"]]
    if set(i["wan"]) & set(i["lan"]):
        raise ConfigError("an interface cannot be both WAN and LAN")
    if i["wan_mode"] not in ("dhcp", "static", "pppoe"):
        raise ConfigError("interfaces.wan_mode must be dhcp, static or pppoe")
    ipaddress.ip_interface(i["lan_address"])
    if i["wan_mode"] == "static":
        ipaddress.ip_interface(i["wan_address"])
        ipaddress.ip_address(i["wan_gateway"])
    for a in i["dhcp_range"]:
        ipaddress.ip_address(a)

    w = cfg["wifi"]
    if w["enabled"]:
        _iface(w["iface"])
        if w["iface"] in i["wan"]:
            raise ConfigError("the Wi-Fi interface cannot be a WAN port")
        if not re.fullmatch(r"[^\x00-\x1f\x7f]{1,32}", w["ssid"]):
            raise ConfigError("Wi-Fi name must be 1-32 characters")
        if not re.fullmatch(r"[\x20-\x7e]{8,63}", w["passphrase"]):
            raise ConfigError("Wi-Fi password must be 8-63 printable characters")
        if not re.fullmatch(r"[A-Z]{2}", w["country"]):
            raise ConfigError("Wi-Fi country must be a 2-letter code")
        if w["band"] not in ("2.4", "5"):
            raise ConfigError("Wi-Fi band must be 2.4 or 5")
        if not isinstance(w["channel"], int) or not 0 <= w["channel"] <= 196:
            raise ConfigError("invalid Wi-Fi channel")

    m = cfg["management"]
    m["allow_from"] = [str(_net(x)) for x in m["allow_from"]]
    m["ports"] = [_port(p) for p in m["ports"]]
    _port(m["gui_port"])
    if m["gui_bind"]:
        ipaddress.ip_address(m["gui_bind"])

    for r in cfg["allow"]:
        if r.get("proto", "tcp") not in PROTOS:
            raise ConfigError(f"allow rule proto must be tcp/udp: {r}")
        r.setdefault("proto", "tcp")
        _port(r["port"])
        r["from"] = "any" if r.get("from", "any") == "any" else str(_net(r["from"]))
        r["iface"] = r.get("iface", "wan")
        if r["iface"] not in ("wan", "lan", "any"):
            _iface(r["iface"])
        r["comment"] = _comment(r.get("comment"))

    for r in cfg["forward"]:
        r.setdefault("proto", "tcp")
        if r["proto"] not in PROTOS:
            raise ConfigError(f"forward proto must be tcp/udp: {r}")
        _port(r["port"])
        ip = ipaddress.ip_address(r["to"])
        if ip.version != 4:
            raise ConfigError("port forwards are IPv4 only (IPv6 needs no NAT: use an allow rule)")
        r["to_port"] = _port(r.get("to_port", r["port"]))
        r["comment"] = _comment(r.get("comment"))

    for r in cfg["ratelimit"]:
        r.setdefault("proto", "tcp")
        if r["proto"] not in PROTOS:
            raise ConfigError(f"ratelimit proto must be tcp/udp: {r}")
        _port(r["port"])
        if not RATE_RE.match(str(r.get("rate", ""))):
            raise ConfigError(f"ratelimit rate must look like '10/minute': {r}")
        r["iface"] = r.get("iface", "wan")
        if r["iface"] not in ("wan", "lan", "any"):
            _iface(r["iface"])

    e = cfg["engine"]
    e["allowlist"] = [str(_net(x)) for x in e["allowlist"]]
    for k in ("block_ttl", "max_block_ttl"):
        parse_duration(e[k])
    if not 0 < e["auto_min_confidence"] <= 1:
        raise ConfigError("engine.auto_min_confidence must be in (0, 1]")

    t = cfg["threatintel"]
    parse_duration(t["refresh"])
    for f in t["feeds"]:
        if not str(f).startswith("https://"):
            raise ConfigError(f"threat feeds must use https: {f}")
    if cfg["accel"]["gpu"] not in ("auto", "on", "off"):
        raise ConfigError("accel.gpu must be auto, on or off")
    if not 0 < cfg["accel"]["gpu_threshold"] <= 1:
        raise ConfigError("accel.gpu_threshold must be in (0, 1]")
    parse_duration(cfg["analyst"]["interval"])
    dd = cfg["ddos"]
    for k, lo, hi in (("syn_per_source", 5, 1_000_000), ("udp_per_source", 5, 1_000_000),
                      ("conn_per_source", 20, 10_000_000), ("attack_drop_pps", 50, 100_000_000),
                      ("attack_factor", 1, 100), ("subnet_block_after", 2, 256)):
        if not isinstance(dd[k], int) or isinstance(dd[k], bool) or not lo <= dd[k] <= hi:
            raise ConfigError(f"ddos.{k} must be a whole number between {lo} and {hi}")
    if parse_duration(dd["calm_after"]) < 30:
        raise ConfigError("ddos.calm_after must be at least 30s")
    g = cfg["geo"]
    if not str(g["source"]).startswith("https://"):
        raise ConfigError("geo.source must be an https:// URL")
    parse_duration(g["refresh"])
    mo = cfg["mobile"]
    if not str(mo["relay"]).startswith("https://"):
        raise ConfigError("mobile.relay must use https")
    if parse_duration(mo["snapshot_interval"]) < 60:
        raise ConfigError("mobile.snapshot_interval must be at least 1m")
    if not isinstance(mo["daily_limit"], int) or not 50 <= mo["daily_limit"] <= 1_000_000:
        raise ConfigError("mobile.daily_limit must be between 50 and 1000000")
    if mo["enabled"]:
        if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", mo["topic"]) or len(mo["key"]) != 43:
            raise ConfigError("mobile pairing data is invalid: pair the phone again")
    for p in cfg["detectors"]["bruteforce_ports"]:
        _port(p)
    return cfg


def load(path: Path | str | None = None, text: str | None = None) -> dict:
    if text is None:
        p = Path(path or DEFAULT_PATH)
        data = tomllib.loads(p.read_text()) if p.exists() else {}
    else:
        data = tomllib.loads(text)
    return validate(_merge(DEFAULTS, data))


# --- minimal TOML writer (the GUI and wizard save config through this) ---

def _toml_val(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if isinstance(v, list):
        return "[" + ", ".join(_toml_val(x) for x in v) + "]"
    raise TypeError(f"cannot serialise {type(v)}")


def dumps(cfg: dict) -> str:
    out = ["# Bulwark configuration. Edited by the web GUI; hand edits are kept.\n"]
    for section, body in cfg.items():
        if isinstance(body, dict):
            out.append(f"[{section}]")
            out += [f"{k} = {_toml_val(v)}" for k, v in body.items()]
            out.append("")
        elif isinstance(body, list):
            for item in body:
                out.append(f"[[{section}]]")
                out += [f"{k} = {_toml_val(v)}" for k, v in item.items()]
                out.append("")
    return "\n".join(out)


def save(cfg: dict, path: Path | str | None = None) -> None:
    validate(copy.deepcopy(cfg))
    p = Path(path or DEFAULT_PATH)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.touch(mode=0o600)          # holds the Wi-Fi password
    tmp.write_text(dumps(cfg))
    tmp.replace(p)
