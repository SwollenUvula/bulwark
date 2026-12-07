"""Country lookup for the attack map, done entirely on the box.

Uses DB-IP's free "IP to Country Lite" database (CC BY 4.0, https://db-ip.com), downloaded
monthly. No address is ever sent anywhere to be looked up.
"""
from __future__ import annotations

import bisect
import gzip
import io
import ipaddress
import logging
import threading
import time
import urllib.request
from array import array
from collections import Counter, deque
from pathlib import Path

log = logging.getLogger("bulwark.geoip")
ATTRIBUTION = "IP geolocation by DB-IP.com (CC BY 4.0)"
MAX_DOWNLOAD = 64 << 20


class GeoDB:
    """Sorted IP ranges -> 2-letter country code. Empty until loaded."""

    def __init__(self):
        self.v4_start = array("I")
        self.v4_end = array("I")
        self.v4_cc: list[str] = []
        self.v6_start: list[int] = []
        self.v6_end: list[int] = []
        self.v6_cc: list[str] = []
        self.date = ""

    @property
    def ready(self) -> bool:
        return bool(self.v4_cc)

    @classmethod
    def from_csv(cls, text_lines, date: str = "") -> "GeoDB":
        db = cls()
        db.date = date
        cc_cache: dict[str, str] = {}
        for line in text_lines:
            parts = line.strip().split(",")
            if len(parts) < 3:
                continue
            a, b, cc = parts[0].strip('"'), parts[1].strip('"'), parts[2].strip('"').upper()
            if len(cc) != 2:
                continue
            cc = cc_cache.setdefault(cc, cc)
            try:
                if ":" in a:
                    db.v6_start.append(int(ipaddress.IPv6Address(a)))
                    db.v6_end.append(int(ipaddress.IPv6Address(b)))
                    db.v6_cc.append(cc)
                else:
                    db.v4_start.append(int(ipaddress.IPv4Address(a)))
                    db.v4_end.append(int(ipaddress.IPv4Address(b)))
                    db.v4_cc.append(cc)
            except ValueError:
                continue
        # The file is sorted already; make sure, since lookups depend on it.
        if any(db.v4_start[i] > db.v4_start[i + 1] for i in range(len(db.v4_start) - 1)):
            order = sorted(range(len(db.v4_cc)), key=db.v4_start.__getitem__)
            db.v4_start = array("I", (db.v4_start[i] for i in order))
            db.v4_end = array("I", (db.v4_end[i] for i in order))
            db.v4_cc = [db.v4_cc[i] for i in order]
        return db

    def lookup(self, ip: str) -> str | None:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if not a.is_global:
            return None
        n = int(a)
        starts, ends, ccs = (self.v4_start, self.v4_end, self.v4_cc) if a.version == 4 else \
            (self.v6_start, self.v6_end, self.v6_cc)
        i = bisect.bisect_right(starts, n) - 1
        if i >= 0 and n <= ends[i]:
            return ccs[i]
        return None


def download(source: str, dest: Path, now: float | None = None) -> Path:
    """Fetch this month's file (falling back to last month's, which DB-IP keeps up)."""
    t = time.gmtime(now or time.time())
    months = [f"{t.tm_year}-{t.tm_mon:02d}"]
    prev = (t.tm_year - (t.tm_mon == 1), 12 if t.tm_mon == 1 else t.tm_mon - 1)
    months.append(f"{prev[0]}-{prev[1]:02d}")
    last = None
    for m in months:
        url = source.replace("{month}", m)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "bulwark-firewall"})
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read(MAX_DOWNLOAD + 1)
            if len(data) > MAX_DOWNLOAD:
                raise ValueError("download too large")
            gzip.GzipFile(fileobj=io.BytesIO(data)).read(100)                   # must be valid gzip
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_suffix(".tmp")
            tmp.write_bytes(data)
            tmp.replace(dest)
            dest.with_suffix(".month").write_text(m)
            return dest
        except Exception as ex:
            last = ex
            log.info("geo database %s not available: %s", m, ex)
    raise RuntimeError(f"could not download the geo database: {last}")


def load(path: Path) -> GeoDB:
    date = path.with_suffix(".month").read_text().strip() if path.with_suffix(".month").exists() else ""
    with gzip.open(path, "rt", encoding="ascii", errors="replace") as f:
        return GeoDB.from_csv(f, date)


class GeoTracker:
    """Where attacks come from: hourly per-country tallies for the last 7 days, plus a live feed."""

    KINDS = ("hits", "blocks", "findings")

    def __init__(self):
        self.db = GeoDB()
        self.lock = threading.Lock()
        self.hours: dict[int, dict[str, list[int]]] = {}       # hour -> cc -> [hits, blocks, findings]
        self.ips: dict[int, Counter] = {}                       # hour -> ip -> hits (top entries only)
        self.ip_cc: dict[str, str] = {}
        self.recent: deque = deque(maxlen=300)                 # (ts, cc, ip, kind)
        self.error = ""

    def record(self, ip: str, kind: str, now: float, weight: int = 1) -> str | None:
        if not self.db.ready or not ip:
            return None
        cc = self.ip_cc.get(ip)
        if cc is None:
            cc = self.db.lookup(ip) or ""
            if len(self.ip_cc) > 200_000:
                self.ip_cc.clear()
            self.ip_cc[ip] = cc
        if not cc:
            return None
        h = int(now // 3600)
        with self.lock:
            row = self.hours.setdefault(h, {}).setdefault(cc, [0, 0, 0])
            row[self.KINDS.index(kind)] += weight
            c = self.ips.setdefault(h, Counter())
            c[ip] += weight
            if len(c) > 5000:                                  # keep memory bounded under floods
                self.ips[h] = Counter(dict(c.most_common(2500)))
            if kind != "hits" or not self.recent or self.recent[-1][2] != ip or now - self.recent[-1][0] > 2:
                self.recent.append((now, cc, ip, kind))
            for old in [k for k in self.hours if k < h - 168]:
                self.hours.pop(old, None)
                self.ips.pop(old, None)
        return cc

    def summary(self, window_s: int, now: float, top_ips: int = 5) -> dict:
        lo = int((now - window_s) // 3600)          # include the partly-covered oldest hour
        out: dict[str, dict] = {}
        ip_tot: Counter = Counter()
        with self.lock:
            for h, ccs in self.hours.items():
                if h < lo:
                    continue
                for cc, (hits, blocks, finds) in ccs.items():
                    r = out.setdefault(cc, {"hits": 0, "blocks": 0, "findings": 0, "ips": []})
                    r["hits"] += hits
                    r["blocks"] += blocks
                    r["findings"] += finds
                for ip, n in self.ips.get(h, {}).items():
                    ip_tot[ip] += n
            recent = [{"ts": round(t), "cc": cc, "ip": ip, "kind": k} for t, cc, ip, k in self.recent if now - t < 120]
        for ip, n in ip_tot.most_common(5000):
            cc = self.ip_cc.get(ip)
            if cc in out and len(out[cc]["ips"]) < top_ips:
                out[cc]["ips"].append([ip, n])
        return {"countries": out, "recent": recent[-60:]}

    def top(self, window_s: int, now: float, n: int = 5) -> list[list]:
        s = self.summary(window_s, now, top_ips=0)["countries"]
        ranked = sorted(s.items(), key=lambda kv: (-kv[1]["hits"], -kv[1]["blocks"], -kv[1]["findings"]))   # same order as the map
        return [[cc, r["hits"], r["blocks"]] for cc, r in ranked[:n]]

    def to_state(self) -> dict:
        with self.lock:
            return {"hours": {str(h): v for h, v in self.hours.items()},
                    "ips": {str(h): dict(c.most_common(200)) for h, c in self.ips.items()}}

    def load_state(self, data: dict) -> None:
        with self.lock:
            self.hours = {int(h): {cc: list(v) for cc, v in ccs.items()} for h, ccs in data.get("hours", {}).items()}
            self.ips = {int(h): Counter(c) for h, c in data.get("ips", {}).items()}
