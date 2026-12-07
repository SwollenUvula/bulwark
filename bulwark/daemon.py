"""bulwarkd: the Bulwark service.

Applies the firewall, runs the monitors/detectors/engine, serves the web GUI
and the local control socket.
"""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import logging
import os
import queue
import secrets
import shutil
import socket
import socketserver
import subprocess
import threading
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from . import accel, config, ddos, geoip, hardware, mobile, netconfig, ruleset, threatintel, tuning
from .detectors import (BruteForceDetector, FeatureAggregator, Finding, FloodDetector,
                        IntelHitDetector, PortScanDetector, SeasonalBaseline)
from .engine import Audit, Engine
from .monitor import ConntrackSource, IfaceCounters, KmsgSource, ReplaySource
from .nft import CommitConfirm, Nft, NftError

log = logging.getLogger("bulwark")
CONTROL_SOCKET = "/run/bulwark/control.sock"
WRITE_CMDS = {"approve", "reject", "block", "unblock", "set_mode", "save_config", "confirm",
              "refresh_intel", "persist", "install", "mobile_pair", "mobile_unpair"}


def own_addresses() -> list[str]:
    try:
        out = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True).stdout
        return [a["local"] for i in json.loads(out or "[]") for a in i.get("addr_info", [])]
    except (OSError, ValueError):
        return []


def is_live_usb() -> bool:
    """Alpine 'diskless' mode: root is tmpfs, config is saved to the boot USB with lbu."""
    try:
        for line in Path("/proc/mounts").read_text().splitlines():
            dev, mnt, fs = line.split()[:3]
            if mnt == "/":
                return fs == "tmpfs"
    except OSError:
        pass
    return False


class Daemon:
    def __init__(self, cfg_path: Path, dry_run: bool = False, replay: Path | None = None):
        self.cfg_path = Path(cfg_path)
        self.cfg = config.load(self.cfg_path)
        self.dry_run = dry_run
        self.replay = replay
        self.lock = threading.RLock()
        st = Path(self.cfg["system"]["state_dir"])
        if dry_run:
            st = Path(os.environ.get("BULWARK_STATE", "./.bulwark-state"))
            self.cfg["system"]["state_dir"] = str(st)
        st.mkdir(parents=True, exist_ok=True)
        self.state_dir = st
        self.nft = Nft(dry_run=dry_run)
        self.commit = CommitConfirm(self.nft, st)
        log_dir = st if dry_run else Path(self.cfg["system"]["log_dir"])
        self.audit = Audit(log_dir / "audit.jsonl")
        self.inv = hardware.inventory()
        self.events: queue.Queue = queue.Queue(maxsize=200_000)
        self.intel: list[str] = []
        self.baseline = SeasonalBaseline(warmup=self.cfg["engine"]["warmup_samples"])
        self.setup_code = None
        self.live_usb = is_live_usb()
        self.last_interval = ({}, Counter(), Counter())
        self.geo = geoip.GeoTracker()
        self._build()
        self.shield = ddos.Shield(self)

    def _build(self):
        self.engine = Engine(self.cfg, self, self.audit, own_addresses())
        self.detectors = [PortScanDetector(self.cfg), BruteForceDetector(self.cfg),
                          FloodDetector(self.cfg), IntelHitDetector()]
        self.agg = FeatureAggregator()
        self.gpu = accel.GpuScorer(self.cfg)
        self.analyst = accel.LlmAnalyst(self.cfg)
        self.mobile = mobile.MobileRelay(self)
        self.audit.listeners = [self.mobile.on_audit, self._geo_on_audit]

    def _geo_on_audit(self, rec: dict) -> None:
        ev = rec.get("event")
        if ev == "block" and rec.get("ip"):
            self.geo.record(rec["ip"].split("/")[0], "blocks", rec.get("ts", time.time()))
        elif ev == "finding" and rec.get("src"):
            self.geo.record(rec["src"], "findings", rec.get("ts", time.time()))

    # ---------------- Actuator (called by the engine) ----------------
    @staticmethod
    def _block_set(target: str) -> str:
        n = ipaddress.ip_network(target, strict=False)
        return ("blocknet_" if ruleset.is_net(target) else "block_") + ("v4" if n.version == 4 else "v6")

    def block(self, ip: str, ttl: int) -> None:
        self.nft.add_element(self._block_set(ip), ip, ttl)

    def unblock(self, ip: str) -> None:
        self.nft.delete_element(self._block_set(ip), ip)

    def add_ratelimit(self, rule: dict) -> None:
        new = copy.deepcopy(self.cfg)
        new["ratelimit"].append({k: rule[k] for k in ("proto", "port", "rate", "iface") if k in rule})
        self._save_and_apply(new, confirm_timeout=0)

    def set_sysctl(self, key: str, value: str) -> None:
        if not self.dry_run:
            Path("/proc/sys", key.replace(".", "/")).write_text(value)
        self.audit.write("sysctl", key=key, value=value)

    # ---------------- firewall ----------------
    def render(self) -> str:
        sh = getattr(self, "shield", None)
        return ruleset.render(self.cfg, self.engine.active_blocks(), self.intel,
                              {"attack": bool(sh and sh.attack), "wan_nets": ddos.wan_networks(self.cfg)})

    def apply_boot(self) -> None:
        try:
            self.commit.apply_now(self.render())
            log.info("firewall ruleset loaded")
        except NftError as e:
            log.error("ruleset failed (%s); loading fail-safe ruleset", e)
            self.audit.write("failsafe", error=str(e))
            self.nft.load(ruleset.failsafe(self.cfg))

    def _save_and_apply(self, new_cfg: dict, confirm_timeout: int = 60) -> None:
        config.validate(new_cfg)
        old = self.cfg
        self.cfg = new_cfg
        try:
            text = self.render()
            if confirm_timeout:
                self.commit.apply(text, confirm_timeout)
            else:
                self.commit.apply_now(text)
        except Exception:
            self.cfg = old
            raise
        self.engine.cfg = new_cfg
        if not self.dry_run:
            config.save(new_cfg, self.cfg_path)
            netconfig.write_all(new_cfg)
            self.persist()

    def persist(self) -> None:
        """Save config + learned state to the USB stick in live mode."""
        self._save_state()
        if self.live_usb and shutil.which("lbu") and not self.dry_run:
            subprocess.run(["lbu", "commit", "-d"], capture_output=True)

    # ---------------- first boot ----------------
    def first_boot(self) -> None:
        i = self.cfg["interfaces"]
        if not i["wan"] and not i["lan"]:
            wan, lan = hardware.guess_roles(self.inv.nics)
            i["wan"], i["lan"] = wan, lan
            log.info("auto-assigned WAN=%s LAN=%s (confirm in the setup wizard)", wan, lan)
        if not self.cfg["system"]["configured"]:
            self.setup_code = f"{secrets.randbelow(1000):03d}-{secrets.randbelow(1000):03d}"
            url = f"https://{netconfig.lan_ip(self.cfg)}"
            msg = (f"\n  Bulwark Firewall OS - first-time setup\n"
                   f"  1. Plug a computer into a LAN port: {', '.join(i['lan']) or '(none found)'}\n"
                   f"  2. Open {url} in a browser\n"
                   f"  3. Enter setup code: {self.setup_code}\n\n")
            print(msg, flush=True)
            if not self.dry_run:
                Path("/run/bulwark").mkdir(parents=True, exist_ok=True)
                Path("/run/bulwark/setup-code").write_text(self.setup_code + "\n")
                try:
                    Path("/etc/issue").write_text(msg)   # shown by future login prompts
                    netconfig.write_all(self.cfg)
                except OSError:
                    pass
                # The login prompt may already be on screen, so also print straight to it.
                for tty in ("/dev/tty1", "/dev/console"):
                    try:
                        with open(tty, "w") as t:
                            t.write("\r\n" + msg.replace("\n", "\r\n"))
                        break
                    except OSError:
                        continue

    def complete_setup(self, data: dict) -> dict:
        from .webui import set_password
        with self.lock:
            new = copy.deepcopy(self.cfg)
            i = new["interfaces"]
            i["wan"] = [data["wan"]] if data.get("wan") else i["wan"]
            if "lan" in data:
                i["lan"] = list(data["lan"])
            if data.get("lan_address"):
                i["lan_address"] = data["lan_address"]
                net = ipaddress.ip_interface(i["lan_address"]).network
                hosts = list(net.hosts())
                i["dhcp_range"] = [str(hosts[min(99, len(hosts) // 3)]), str(hosts[-2])]
                new["management"]["allow_from"] = [str(net)]
            if data.get("wan_mode") in ("dhcp", "static", "pppoe"):
                i["wan_mode"] = data["wan_mode"]
                i["wan_address"] = data.get("wan_address", "")
                i["wan_gateway"] = data.get("wan_gateway", "")
            w = data.get("wifi")
            if isinstance(w, dict):
                new["wifi"].update({k: w[k] for k in ("enabled", "iface", "ssid", "passphrase", "country", "band")
                                    if k in w})
            if data.get("mode") in config.MODES:
                new["system"]["mode"] = data["mode"]
            if data.get("hostname"):
                new["system"]["hostname"] = data["hostname"]
            new["system"]["configured"] = True
            config.validate(new)
            set_password(data["password"], self._pw_path())
            self._save_and_apply(new, confirm_timeout=0)
            self.setup_code = None
            if not self.dry_run:
                Path("/etc/issue").write_text(
                    f"\n  Bulwark Firewall OS\n  Manage at https://{netconfig.lan_ip(new)}\n\n")
            return {"ok": True, "gui": f"https://{netconfig.lan_ip(new)}"}

    def _pw_path(self) -> Path:
        return (self.state_dir if self.dry_run else self.cfg_path.parent) / "admin.hash"

    # ---------------- API (web GUI + control socket) ----------------
    def api(self, cmd: str, args: dict | None = None) -> dict:
        a = args or {}
        with self.lock:
            e = self.engine
            if cmd == "status":
                return {"mode": e.mode, "configured": self.cfg["system"]["configured"],
                        "live_usb": self.live_usb, "blocks": len(e.blocks),
                        "pending": sum(p.status == "pending" for p in e.proposals.values()),
                        "intel_entries": len(self.intel), "gpu": self.gpu.ok,
                        "gpu_devices": [g.__dict__ for g in self.inv.gpus],
                        "analyst": {"enabled": self.analyst.enabled, "summary": self.analyst.last_summary,
                                    "level": self.analyst.last_level},
                        "rollback_pending": self.commit.deadline,
                        "interfaces": self.cfg["interfaces"], "hostname": self.cfg["system"]["hostname"]}
            if cmd == "hardware":
                return self.inv.to_dict()
            if cmd == "findings":
                return {"findings": [f.to_dict() for f in list(e.findings)[-200:]][::-1]}
            if cmd == "proposals":
                return {"proposals": [p.to_dict() for p in e.proposals.values()][::-1]}
            if cmd == "blocks":
                return {"blocks": [{"ip": ip, "ttl": ttl} for ip, ttl in e.active_blocks()]}
            if cmd == "disks":
                return {"live_usb": self.live_usb, "disks": self._install_targets()}
            if cmd == "install":
                disk = str(a.get("disk", ""))
                if not self.live_usb:
                    return {"ok": False, "message": "already installed (not running from USB)"}
                if disk not in {d["name"] for d in self._install_targets()} or a.get("confirm") != disk:
                    return {"ok": False, "message": "type the disk name exactly to confirm"}
                self.audit.write("install_started", disk=disk)
                threading.Thread(target=self._install, args=(disk,), daemon=True).start()
                return {"ok": True, "message": f"Installing to {disk}. This takes a few minutes; then remove the USB and reboot."}
            if cmd == "leases":
                return {"leases": netconfig.leases()}
            if cmd == "audit":
                return {"audit": list(self.audit.recent)[-200:][::-1]}
            if cmd == "get_config":
                c = copy.deepcopy(self.cfg)
                c["wifi"]["passphrase"] = "********" if c["wifi"]["passphrase"] else ""
                c["mobile"]["key"] = c["mobile"]["token_hash"] = "(hidden)"
                return {"config": c}
            if cmd == "geo_map":
                windows = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}
                w = (args or {}).get("window", "24h")
                w = w if w in windows else "24h"
                res = self.geo.summary(windows[w], time.time())
                res.update(window=w, ready=self.geo.db.ready, enabled=self.cfg["geo"]["enabled"],
                           db_date=self.geo.db.date, error=self.geo.error, attribution=geoip.ATTRIBUTION)
                return res
            if cmd == "ddos_status":
                st = self.shield.status()
                _, srcs, _ = self.last_interval
                st["top_sources"] = [[ip, n] for ip, n in srcs.most_common(10)]
                return st
            if cmd == "mobile_status":
                return self.mobile.status()
            if cmd == "mobile_pair":
                new = copy.deepcopy(self.cfg)
                cert = None if self.dry_run else Path("/etc/bulwark/tls/cert.pem")
                port = new["management"]["gui_port"]
                local = f"https://{netconfig.lan_ip(new)}" + ("" if port == 443 else f":{port}")
                new["mobile"], uri = mobile.new_pairing(new, cert, local)
                self._save_and_apply(new, confirm_timeout=0)
                self.mobile.next_snapshot = 0          # send a first snapshot right away
                self.audit.write("mobile_paired")
                return {"ok": True, "uri": uri}
            if cmd == "mobile_unpair":
                new = copy.deepcopy(self.cfg)
                new["mobile"].update(enabled=False, topic="", key="", token_hash="")
                self._save_and_apply(new, confirm_timeout=0)
                self.audit.write("mobile_unpaired")
                return {"ok": True}
            if cmd == "ruleset":
                return {"ruleset": self.render()}
            if cmd == "approve":
                ok, msg = e.approve(int(a["id"]))
                return {"ok": ok, "message": msg}
            if cmd == "reject":
                return {"ok": e.reject(int(a["id"]))}
            if cmd == "block":
                ok, msg = e.manual_block(a["ip"], config.parse_duration(a.get("ttl", "1h")))
                return {"ok": ok, "message": msg}
            if cmd == "unblock":
                return {"ok": e.unblock(a["ip"])}
            if cmd == "set_mode":
                if a.get("mode") not in config.MODES:
                    return {"ok": False, "message": "bad mode"}
                new = copy.deepcopy(self.cfg)
                new["system"]["mode"] = a["mode"]
                self._save_and_apply(new, confirm_timeout=0)
                self.audit.write("mode", mode=a["mode"])
                return {"ok": True}
            if cmd == "save_config":
                incoming = a["config"]
                incoming["mobile"] = copy.deepcopy(self.cfg["mobile"])   # managed by mobile_pair only
                if incoming.get("wifi", {}).get("passphrase") == "********":
                    incoming["wifi"]["passphrase"] = self.cfg["wifi"]["passphrase"]
                new = config.validate(config._merge(config.DEFAULTS, incoming))
                self._save_and_apply(new, confirm_timeout=int(a.get("confirm_timeout", 60)))
                return {"ok": True, "confirm_within": int(a.get("confirm_timeout", 60))}
            if cmd == "confirm":
                ok = self.commit.confirm()
                if ok:
                    self.persist()
                return {"ok": ok}
            if cmd == "refresh_intel":
                threading.Thread(target=self._refresh_intel, daemon=True).start()
                return {"ok": True}
            if cmd == "persist":
                self.persist()
                return {"ok": True}
        return {"ok": False, "message": f"unknown command {cmd}"}

    def _install_targets(self) -> list[dict]:
        try:
            out = subprocess.run(["bulwark-install", "--list"], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            return []
        disks = []
        for line in out.splitlines():
            parts = line.split(None, 2)
            if parts:
                disks.append({"name": parts[0], "size": parts[1] if len(parts) > 1 else "",
                              "model": parts[2] if len(parts) > 2 else ""})
        return disks

    def _install(self, disk: str):
        if self.dry_run:
            return
        p = subprocess.run(["bulwark-install", disk, "--yes"], capture_output=True, text=True)
        self.audit.write("install_finished" if p.returncode == 0 else "install_failed",
                         disk=disk, output=(p.stdout + p.stderr)[-2000:])

    # ---------------- background work ----------------
    def _refresh_intel(self):
        if not self.cfg["threatintel"]["enabled"]:
            return
        nets = threatintel.refresh(self.cfg)
        with self.lock:
            self.intel = nets
            try:
                self.nft.replace_set("intel_v4", [n for n in nets if ":" not in n])
                self.nft.replace_set("intel_v6", [n for n in nets if ":" in n])
                self.audit.write("intel_refresh", entries=len(nets))
            except NftError as ex:
                log.error("loading threat intel failed: %s", ex)

    def _geo_path(self) -> Path:
        return self.state_dir / "geo" / "dbip-country.csv.gz"

    def _refresh_geo(self, force: bool = False):
        """Load the country database from disk, downloading it when missing or stale."""
        g = self.cfg["geo"]
        if not g["enabled"]:
            return
        path = self._geo_path()
        stale = not path.exists() or time.time() - path.stat().st_mtime > config.parse_duration(g["refresh"])
        try:
            if (stale or force) and not self.dry_run:
                geoip.download(g["source"], path)
            if path.exists():
                db = geoip.load(path)
                self.geo.db = db
                self.geo.ip_cc.clear()
                self.geo.error = ""
                log.info("geo database %s loaded (%d ranges)", db.date, len(db.v4_cc) + len(db.v6_cc))
        except Exception as ex:
            self.geo.error = str(ex)[:200]
            log.warning("attack map unavailable: %s", ex)

    def _analyst_run(self, summary: dict):
        actions = self.analyst.analyse(summary)
        with self.lock:
            for a in actions:
                if a["kind"] == "block":
                    self.engine.propose("block", a["target"], {"ttl": config.parse_duration(a["ttl"])},
                                        a["reason"], a["confidence"], "llm-analyst")
                else:
                    rule = {k: a[k] for k in ("proto", "port", "rate")} | {"iface": "wan"}
                    self.engine.propose("ratelimit", f"{a['proto']}/{a['port']}", rule,
                                        a["reason"], a["confidence"], "llm-analyst")

    def _interval(self, buf, counters: IfaceCounters, now: float):
        ports = Counter(self.agg.ports)
        feats, srcs = self.agg.snapshot(counters.sample())
        self.last_interval = (feats, srcs, ports)
        hour = datetime.fromtimestamp(now).hour
        z_lim = self.cfg["engine"]["anomaly_z"]
        new_findings: list[Finding] = []
        for k, v in feats.items():
            z = self.baseline.zscore(k, v, hour)
            anomalous = z is not None and z > z_lim
            self.baseline.update(k, v, hour, anomalous)
            if anomalous and k in ("drops", "new_conns", "unique_srcs"):
                top = srcs.most_common(3)
                new_findings.append(Finding("traffic_anomaly", None, 0.5, min(0.95, 0.5 + z / 20),
                                            f"{k} = {v:.0f}, {z:.1f} sigma above learned normal for {hour}:00",
                                            {"metric": k, "z": round(z, 2), "top_sources": top}, now))
                # Attribute part of the anomaly to the heaviest sources.
                for src, cnt in top:
                    if cnt > max(20, v * 0.3):
                        new_findings.append(Finding("anomaly_contributor", src, 0.4, 0.6,
                                                    f"{cnt} of {v:.0f} {k} this interval", {"metric": k}, now))
        new_findings += self.gpu.score(buf, now)
        bf = self.detectors[1]
        for port, n in bf.distributed(now):
            if not any(r["port"] == port for r in self.cfg["ratelimit"]):
                self.engine.propose("ratelimit", f"tcp/{port}",
                                    {"proto": "tcp", "port": port, "rate": "10/minute", "iface": "wan"},
                                    f"distributed attack: {n} sources hitting port {port} in 10 min", 0.8)
        try:
            cnt = int(Path("/proc/sys/net/netfilter/nf_conntrack_count").read_text())
            mx = int(Path("/proc/sys/net/netfilter/nf_conntrack_max").read_text())
            if mx and cnt / mx > 0.85:
                self.engine.propose("tune", "net.netfilter.nf_conntrack_max", {"value": min(mx * 2, 16_777_216)},
                                    f"connection table {cnt}/{mx} ({cnt / mx:.0%}) full", 0.9)
        except (OSError, ValueError):
            pass
        for f in new_findings:
            self.engine.ingest(f, now)
        self.engine.tick(now)
        self._shield_tick(now)
        return feats, srcs

    def _shield_tick(self, now: float, counters=None) -> None:
        change = self.shield.update(now, counters)
        if not change:
            return
        dd = self.cfg["ddos"]
        if change == "attack":
            self.engine.subnet_after = max(2, dd["subnet_block_after"] // 2)
            self.audit.write("ddos_attack", drop_pps=round(sum(self.shield.rates.values())),
                             kind=self.shield.top_kind(), factor=dd["attack_factor"])
            log.warning("under attack: tightening per-source limits by %sx", dd["attack_factor"])
        else:
            self.engine.subnet_after = dd["subnet_block_after"] if dd["enabled"] else 0
            self.audit.write("ddos_calm", minutes=round((now - self.shield.attack_since) / 60),
                             peak_pps=round(self.shield.peak))
            log.warning("attack over: limits back to normal")
        try:
            self.commit.apply_now(self.render())
        except NftError as ex:
            log.error("could not change shield limits: %s", ex)

    def _save_state(self):
        data = {"engine": self.engine.to_state(), "baseline": self.baseline.to_dict(), "geo": self.geo.to_state()}
        p = self.state_dir / "state.json"
        p.with_suffix(".tmp").write_text(json.dumps(data))
        p.with_suffix(".tmp").replace(p)

    def _load_state(self):
        p = self.state_dir / "state.json"
        if p.exists():
            try:
                data = json.loads(p.read_text())
                self.engine.load_state(data.get("engine", {}))
                self.baseline.load(data.get("baseline", {}))
                self.geo.load_state(data.get("geo", {}))
            except (ValueError, OSError) as e:
                log.warning("state not loaded: %s", e)

    def run(self, gui: bool = True, gui_http_port: int | None = None, until_empty: bool = False):
        self.first_boot()
        self._load_state()
        self.apply_boot()       # first: loading the ruleset loads nf_conntrack, which tuning adjusts
        if self.cfg["tuning"]["enabled"]:
            acts = tuning.plan(self.inv, self.cfg, None if self.dry_run else tuning.ring_max)
            for a, res in tuning.apply(acts, self.dry_run):
                log.info("tuning %s %s: %s (%s)", a.kind, a.target, res, a.why)
        if self.inv.unsupported_nics:
            log.warning("network cards without a driver: %s", self.inv.unsupported_nics)

        sources = ([ReplaySource(self.events, self.replay)] if self.replay
                   else [KmsgSource(self.events), ConntrackSource(self.events)])
        for s in sources:
            s.start()
        if gui:
            from .webui import serve
            threading.Thread(target=serve, args=(self, gui_http_port), daemon=True).start()
        if not self.dry_run:
            threading.Thread(target=self._control_socket, daemon=True).start()

        counters = IfaceCounters()
        interval = self.cfg["engine"]["interval"]
        intel_every = config.parse_duration(self.cfg["threatintel"]["refresh"])
        analyst_every = config.parse_duration(self.cfg["analyst"]["interval"])
        next_tick = time.time() + interval
        next_intel = time.time() + (5 if not self.dry_run else 1e12)
        threading.Thread(target=self._refresh_geo, daemon=True).start()
        next_geo = time.time() + 86400
        next_analyst = time.time() + analyst_every
        next_save = time.time() + 3600
        buf = []
        while True:
            try:
                ev = self.events.get(timeout=0.5)
                with self.lock:
                    if self.cfg["engine"]["enabled"]:
                        for d in self.detectors:
                            if f := d.feed(ev):
                                self.engine.ingest(f, ev.ts)
                    self.agg.feed(ev)
                    if ev.kind in ("drop", "fwd_drop"):
                        self.geo.record(ev.src, "hits", ev.ts)
                    buf.append(ev)
                    if len(buf) > 100_000:
                        buf = buf[-50_000:]
            except queue.Empty:
                if until_empty and not any(s.is_alive() for s in sources):
                    with self.lock:
                        self._interval(buf, counters, time.time())
                        self.mobile.tick(time.time())
                    return
            now = time.time()
            if now >= next_tick:
                with self.lock:
                    self._interval(buf, counters, now)
                    if self.commit.tick(now):
                        self.audit.write("rollback")
                buf, next_tick = [], now + interval
            if now >= next_intel:
                threading.Thread(target=self._refresh_intel, daemon=True).start()
                next_intel = now + intel_every
            if now >= next_geo:
                threading.Thread(target=self._refresh_geo, daemon=True).start()   # re-downloads when stale
                next_geo = now + 86400
            if now >= next_analyst and self.analyst.enabled:
                f, s_, p_ = self.last_interval
                summary = self.analyst.build_summary(f, s_, list(self.engine.findings), p_)
                threading.Thread(target=self._analyst_run, args=(summary,), daemon=True).start()
                next_analyst = now + analyst_every
            with self.lock:
                self.mobile.tick(now)
            if now >= next_save:
                with self.lock:
                    self.persist()
                next_save = now + 3600

    def _control_socket(self):
        path = Path(CONTROL_SOCKET)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.unlink()
        daemon = self

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    req = json.loads(self.rfile.readline(1_000_000))
                    res = daemon.api(req.get("cmd", ""), req.get("args"))
                except Exception as ex:
                    res = {"ok": False, "message": str(ex)}
                self.wfile.write((json.dumps(res, default=str) + "\n").encode())

        srv = socketserver.ThreadingUnixStreamServer(str(path), H)
        os.chmod(path, 0o600)   # root only
        srv.serve_forever()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bulwarkd", description="Bulwark adaptive firewall daemon")
    ap.add_argument("-c", "--config", default=str(config.DEFAULT_PATH))
    ap.add_argument("--dry-run", action="store_true", help="never touch the system (development)")
    ap.add_argument("--replay", help="feed events from a JSONL file instead of the kernel")
    ap.add_argument("--no-gui", action="store_true")
    ap.add_argument("--gui-http", type=int, metavar="PORT",
                    help="development only: serve the GUI over plain HTTP on 127.0.0.1:PORT")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    d = Daemon(Path(a.config), dry_run=a.dry_run, replay=Path(a.replay) if a.replay else None)
    try:
        d.run(gui=not a.no_gui, gui_http_port=a.gui_http)
    except KeyboardInterrupt:
        d.persist()


if __name__ == "__main__":
    main()
