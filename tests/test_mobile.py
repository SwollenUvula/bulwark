import base64
import json
import os
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from bulwark import mobile
from bulwark.daemon import Daemon
from bulwark.detectors import Finding
from bulwark.webui import Sessions, make_handler

ROOT = Path(__file__).resolve().parents[1]


def test_rfc8439_aead_vector():
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
          b"for the future, sunscreen would be it.")
    out = mobile.aead_encrypt(key, nonce, pt, aad)
    assert out[:16].hex() == "d31a8d34648e60db7b86afbc53ef7ec2"
    assert out[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691"
    assert mobile.aead_decrypt(key, nonce, out, aad) == pt


def test_rfc8439_poly1305_vector():
    key = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    assert mobile.poly1305(key, b"Cryptographic Forum Research Group").hex() == "a8061dc1305136c6c22b8baf0c0127a9"


def test_seal_roundtrip_and_tamper():
    key, topic = os.urandom(32), "bwtesttopic1234567"
    text = mobile.seal(key, topic, {"t": "snap", "x": 1})
    assert mobile.open_sealed(key, topic, text) == {"t": "snap", "x": 1}
    raw = bytearray(base64.b64decode(text))
    raw[20] ^= 1
    with pytest.raises(ValueError):
        mobile.open_sealed(key, topic, base64.b64encode(bytes(raw)).decode())
    with pytest.raises(ValueError):                       # bound to its topic
        mobile.open_sealed(key, "bwothertopic1234567", text)
    with pytest.raises(ValueError):
        mobile.open_sealed(os.urandom(32), topic, text)


@pytest.fixture
def daemon(tmp_path, monkeypatch):
    monkeypatch.setenv("BULWARK_STATE", str(tmp_path / "state"))
    p = tmp_path / "bulwark.toml"
    p.write_text('[system]\nconfigured = true\nmode = "auto"\n[interfaces]\nwan = ["eth0"]\nlan = ["eth1"]\n'
                 '[threatintel]\nenabled = false\n')
    return Daemon(p, dry_run=True)


def pair(d):
    res = d.api("mobile_pair")
    q = {k: v[0] for k, v in parse_qs(urlparse(res["uri"]).query).items()}
    return res["uri"], q


def test_pairing_uri_and_redaction(daemon):
    uri, q = pair(daemon)
    assert uri.startswith("bulwark://pair?") and q["r"] == "https://ntfy.sh"
    assert len(mobile.b64url_decode(q["k"])) == 32 and q["l"] == "https://192.168.1.1"
    cfg = daemon.api("get_config")["config"]["mobile"]
    assert cfg["key"] == "(hidden)" and q["k"] not in json.dumps(daemon.api("get_config"))
    # saving other settings from the GUI must not wipe or replace the pairing
    full = daemon.api("get_config")["config"]
    daemon.api("save_config", {"config": full, "confirm_timeout": 0})
    assert daemon.cfg["mobile"]["key"] == q["k"]
    # re-pairing rotates everything (old phone stops working)
    _, q2 = pair(daemon)
    assert q2["k"] != q["k"] and q2["t"] != q["t"] and q2["a"] != q["a"]


def test_snapshot_fits_relay_message_even_when_busy(daemon):
    pair(daemon)
    e = daemon.engine
    import time
    t0 = time.time()
    for n in range(300):
        e.ingest(Finding("port_scan", f"45.{n // 250}.{n % 250}.7", 0.6, 0.99,
                         "vertical scan: 60 ports / 1 hosts in 60s " + "x" * 60, ts=t0 + n * 0.01), now=t0 + n * 0.01)
    snap = mobile.snapshot(daemon)
    key = mobile.b64url_decode(daemon.cfg["mobile"]["key"])
    body = mobile.seal(key, daemon.cfg["mobile"]["topic"], snap)
    assert len(body) <= mobile.MAX_BODY
    assert snap["blocks_n"] == len(e.blocks) > 25          # counts stay exact even when lists are trimmed


def test_alerts_batched_and_budget_enforced(daemon):
    pair(daemon)
    r = daemon.mobile
    sent = []
    r._send = lambda msg: (sent.append(msg), setattr(r, "busy", False))
    r.tick(1000)
    assert sent[-1]["t"] == "snap"
    daemon.engine.manual_block("45.33.32.156", 60)
    daemon.engine.manual_block("45.33.32.157", 60)
    r.tick(1001)
    assert sent[-1]["t"] == "alert" and len(sent[-1]["items"]) == 2
    daemon.engine.manual_block("45.33.32.158", 60)
    r.tick(1010)                                             # within a minute: held back
    assert sent[-1]["t"] == "alert" and len(sent) == 2
    r.tick(1062)
    assert len(sent) == 3 and sent[-1]["items"][0]["title"] == "Blocked 45.33.32.158"
    # daily cap: snapshots stop first (alerts keep a reserve), then everything
    r.sent_today = daemon.cfg["mobile"]["daily_limit"] - mobile.ALERT_RESERVE
    r.next_snapshot = 0
    r.tick(2000)
    assert len(sent) == 3
    r.sent_today = daemon.cfg["mobile"]["daily_limit"]
    daemon.engine.manual_block("45.33.32.159", 60)
    r.tick(3000)
    assert len(sent) == 3


def test_live_view_requires_token(daemon):
    _, q = pair(daemon)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(daemon, Sessions(), False))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}/api/mobile/snapshot"

    def get(token):
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"} if token else {})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, None
    assert get(None)[0] == 401 and get("wrong")[0] == 401
    code, snap = get(q["a"])
    assert code == 200 and snap["live"] and snap["host"] == "bulwark"
    # the token is read-only: it can't reach any other API
    req = urllib.request.Request(url.replace("mobile/snapshot", "status"), headers={"Authorization": f"Bearer {q['a']}"})
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(req)
    srv.shutdown()


def test_unpair(daemon):
    pair(daemon)
    daemon.api("mobile_unpair")
    assert not daemon.mobile.active and daemon.cfg["mobile"]["key"] == ""


def test_rate_limited_relay_backs_off_and_keeps_alerts(daemon, monkeypatch):
    import email.message
    import urllib.request as ur
    pair(daemon)
    r = daemon.mobile
    daemon.dry_run = False
    calls = []

    def fake_urlopen(req, timeout=0):
        calls.append(req.full_url)
        h = email.message.Message()
        h["Retry-After"] = "1800"
        raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", h, None)
    monkeypatch.setattr(ur, "urlopen", fake_urlopen)
    r._send_async = lambda msg: (setattr(r, "busy", True), r._send(msg))     # synchronous for the test
    r.next_snapshot = float("inf")
    daemon.engine.manual_block("45.33.32.156", 60)
    r.tick(1000)
    assert len(calls) == 1 and "rate-limiting" in r.last_error
    assert len(r.queue) == 1                       # the alert wasn't lost
    assert r.paused_until > __import__("time").time() + 1700
    r.tick(1100)
    assert len(calls) == 1                         # respects Retry-After
