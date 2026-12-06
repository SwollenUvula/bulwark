import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from bulwark import config
from bulwark.daemon import Daemon
from bulwark.webui import Sessions, make_handler

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def daemon(tmp_path, monkeypatch):
    monkeypatch.setenv("BULWARK_STATE", str(tmp_path / "state"))
    p = tmp_path / "bulwark.toml"
    p.write_text('[interfaces]\nwan = ["eth0"]\nlan = ["eth1"]\n[threatintel]\nenabled = false\n'
                 '[engine]\nwarmup_samples = 5\n')
    d = Daemon(p, dry_run=True)
    d.first_boot()
    return d


def test_end_to_end_simulation(daemon, tmp_path):
    traffic = tmp_path / "t.jsonl"
    traffic.write_text(subprocess.run([sys.executable, str(ROOT / "tools/simulate.py")],
                                      capture_output=True, text=True, check=True).stdout)
    daemon.cfg["system"]["mode"] = "auto"
    from bulwark.monitor import ReplaySource
    daemon.replay = traffic
    daemon.run(gui=False, until_empty=True)
    blocked = {ip for ip, _ in daemon.engine.active_blocks(now=0)}
    assert "45.33.32.156" in blocked          # port scanner auto-blocked
    assert "185.220.101.9" in blocked         # SSH brute-forcer auto-blocked
    assert not any(ip.startswith("192.168.") for ip in blocked)
    kinds = {p.kind for p in daemon.engine.proposals.values()}
    assert "ratelimit" in kinds               # distributed RDP attack -> proposes a new rule


@pytest.fixture
def web(daemon):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(daemon, Sessions(), False))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield daemon, f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def req(url, body=None, headers=None):
    r = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                               headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read()), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), e.headers


def test_setup_login_csrf_flow(web):
    d, base = web
    code, st, _ = req(base + "/api/state")
    assert st["configured"] is False and st["nics"] is not None
    assert req(base + "/api/status")[0] == 401
    setup = {"wan": "eth0", "lan": ["eth1"], "password": "a-strong-password", "mode": "suggest"}
    assert req(base + "/api/setup", {**setup, "code": "000-000"})[0] == 403
    code, res, _ = req(base + "/api/setup", {**setup, "code": d.setup_code})
    assert code == 200 and res["ok"]
    assert req(base + "/api/setup", {**setup, "code": "x"})[0] == 403   # cannot redo setup
    assert req(base + "/api/login", {"password": "wrong"})[0] == 403
    code, res, h = req(base + "/api/login", {"password": "a-strong-password"})
    cookie = h["Set-Cookie"].split(";")[0]
    assert "HttpOnly" in h["Set-Cookie"] and "SameSite=Strict" in h["Set-Cookie"]
    assert req(base + "/api/status", headers={"Cookie": cookie})[1]["mode"] == "suggest"
    # write without CSRF token is refused; with it, accepted
    assert req(base + "/api/set_mode", {"mode": "auto"}, {"Cookie": cookie})[0] == 403
    code, r, _ = req(base + "/api/set_mode", {"mode": "auto"}, {"Cookie": cookie, "X-CSRF-Token": res["csrf"]})
    assert code == 200 and d.cfg["system"]["mode"] == "auto"


def test_login_throttle(web):
    d, base = web
    d.cfg["system"]["configured"] = True
    for _ in range(5):
        req(base + "/api/login", {"password": "nope"})
    assert req(base + "/api/login", {"password": "nope"})[0] == 429


def test_static_and_traversal(web):
    _, base = web
    with urllib.request.urlopen(base + "/") as r:
        assert b"Bulwark" in r.read() and "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert req(base + "/../daemon.py")[0] == 404
    assert req(base + "/%2e%2e/daemon.py")[0] == 404


def test_gui_javascript_parses():
    import shutil
    if not shutil.which("node"):
        pytest.skip("node not installed")
    p = subprocess.run(["node", "--check", str(ROOT / "bulwark/static/app.js")], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr


def test_https_gui_survives_idle_connections(daemon, tmp_path):
    """Browsers pre-connect without sending anything; that must not freeze the GUI."""
    import shutil
    import socket
    import ssl
    if not shutil.which("openssl"):
        pytest.skip("openssl not installed")
    from bulwark.webui import TLSServer, ensure_cert, tls_context
    ctx = tls_context(*ensure_cert(tmp_path / "tls"))
    srv = TLSServer(("127.0.0.1", 0), make_handler(daemon, Sessions(), True), ctx)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_port
    idle = [socket.create_connection(("127.0.0.1", port)) for _ in range(3)]   # never send a byte
    client = ssl.create_default_context()
    client.check_hostname = False
    client.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(f"https://127.0.0.1:{port}/api/state", context=client, timeout=5) as r:
        assert json.loads(r.read())["configured"] is False
    for s in idle:
        s.close()
    srv.shutdown()


def test_http_redirects_to_https():
    import http.client
    from bulwark.webui import RedirectHandler
    srv = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    srv.https_port = 443
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
    c.request("GET", "/anything")
    r = c.getresponse()
    assert r.status == 301 and r.getheader("Location") == "https://127.0.0.1/"
    srv.shutdown()


def test_management_ports_include_http_redirect(cfg):
    from bulwark import ruleset
    assert "tcp dport { 22, 80, 443 } accept" in ruleset.render(cfg)
