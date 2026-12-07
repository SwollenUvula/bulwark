import gzip
import io
import json
import threading
import urllib.request
from pathlib import Path

import pytest

from bulwark import geoip, mobile

CSV = """1.0.0.0,1.0.0.255,AU
5.0.0.0,5.255.255.255,DE
45.155.204.0,45.155.205.255,RU
117.0.0.0,117.255.255.255,CN
2a00:1450::,2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff,DE
"""


def db():
    return geoip.GeoDB.from_csv(io.StringIO(CSV), "2026-12")


@pytest.mark.parametrize("ip,cc", [("1.0.0.7", "AU"), ("45.155.205.233", "RU"), ("117.104.174.102", "CN"),
                                   ("2a00:1450:4001::1", "DE"), ("9.9.9.9", None), ("192.168.1.5", None),
                                   ("not-an-ip", None), ("4.255.255.255", None)])
def test_lookup(ip, cc):
    assert db().lookup(ip) == cc


def test_tracker_windows_and_top():
    t = geoip.GeoTracker()
    t.db = db()
    now = 1_800_000_000.0
    for _ in range(30):
        t.record("117.1.2.3", "hits", now - 60)
    for _ in range(10):
        t.record("45.155.205.233", "hits", now - 3 * 3600 - 10)  # outside the last hour
    t.record("45.155.205.233", "blocks", now - 3 * 3600 - 10)
    assert t.record("192.168.1.9", "hits", now) is None             # home network never plotted
    hour = t.summary(3600, now)["countries"]
    day = t.summary(86400, now)["countries"]
    assert set(hour) == {"CN"} and day["RU"] == {"hits": 10, "blocks": 1, "findings": 0, "ips": [["45.155.205.233", 11]]}
    assert t.top(86400, now)[0][0] in ("CN", "RU") and len(t.top(86400, now)) == 2
    t2 = geoip.GeoTracker()
    t2.load_state(json.loads(json.dumps(t.to_state())))            # survives a restart
    t2.db, t2.ip_cc = t.db, dict(t.ip_cc)
    assert t2.summary(86400, now)["countries"]["CN"]["hits"] == 30


def test_old_hours_are_dropped():
    t = geoip.GeoTracker()
    t.db = db()
    t.record("1.0.0.1", "hits", 0)
    t.record("1.0.0.1", "hits", 200 * 3600)
    assert min(t.hours) == 200


def test_download_falls_back_to_last_month(tmp_path, monkeypatch):
    seen = []
    gz = gzip.compress(CSV.encode())

    class R(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): pass

    def fake(req, timeout=0):
        seen.append(req.full_url)
        if "2026-12" in req.full_url:
            raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)
        return R(gz)
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    p = geoip.download("https://x.example/db-{month}.csv.gz", tmp_path / "g.csv.gz", now=1796592567)
    assert [u[-14:-7] for u in seen] == ["2026-12", "2026-11"]
    d = geoip.load(p)
    assert d.date == "2026-11" and d.lookup("5.1.1.1") == "DE"


def test_daemon_map_api_and_phone_snapshot(tmp_path, monkeypatch):
    from bulwark.daemon import Daemon
    from bulwark.detectors import Finding
    monkeypatch.setenv("BULWARK_STATE", str(tmp_path / "state"))
    p = tmp_path / "bulwark.toml"
    p.write_text('[system]\nconfigured = true\nmode = "auto"\n[interfaces]\nwan = ["eth0"]\nlan = ["eth1"]\n'
                 '[threatintel]\nenabled = false\n')
    d = Daemon(p, dry_run=True)
    g = d._geo_path()
    g.parent.mkdir(parents=True)
    g.write_bytes(gzip.compress(CSV.encode()))
    d._refresh_geo()
    import time
    now = time.time()
    d.engine.ingest(Finding("port_scan", "45.155.205.233", 0.7, 0.95, "scan", ts=now), now=now)
    res = d.api("geo_map", {"window": "1h"})
    assert res["ready"] and res["countries"]["RU"]["findings"] == 1 and res["countries"]["RU"]["blocks"] == 1
    assert "DB-IP" in res["attribution"] and res["recent"]
    assert d.api("geo_map", {"window": "bogus"})["window"] == "24h"
    snap = mobile.snapshot(d)
    assert snap["geo"][0][0] == "RU" and snap["ddos"]["attack"] is False


def test_world_map_data_is_sane():
    w = json.loads((Path(__file__).resolve().parents[1] / "bulwark/static/world.json").read_text())
    ccs = {c["cc"] for c in w["countries"]}
    assert {"US", "CN", "RU", "BR", "DE", "FR", "NO", "IN", "AU"} <= ccs
    assert all(0 <= c["x"] <= w["w"] and 0 <= c["y"] <= w["h"] for c in w["countries"])
