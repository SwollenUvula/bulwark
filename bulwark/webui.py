"""Web GUI server (HTTPS, stdlib only).

Security: TLS (self-signed cert generated on first boot), PBKDF2 password,
random session cookies (HttpOnly, Secure, SameSite=Strict), CSRF header on
every write, login throttling, strict CSP. The firewall itself only lets
management networks reach this port. First-time setup requires the one-time
code shown on the device's console, so nobody else on the LAN can claim it.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import ssl
import subprocess
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import netconfig

log = logging.getLogger("bulwark.webui")
STATIC = Path(__file__).parent / "static"
TLS_DIR = Path("/etc/bulwark/tls")
SESSION_TTL = 8 * 3600
PBKDF2_ITERS = 600_000
READ_CMDS = {"status", "ddos_status", "geo_map", "mobile_status", "disks", "leases", "hardware", "findings", "proposals", "blocks", "audit", "get_config", "ruleset"}
WRITE_CMDS = {"approve", "reject", "block", "unblock", "set_mode", "save_config", "confirm",
              "refresh_intel", "persist", "install", "mobile_pair", "mobile_unpair"}
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css",
         ".svg": "image/svg+xml", ".json": "application/json",
         ".txt": "text/plain; charset=utf-8"}


def hash_password(pw: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, PBKDF2_ITERS)
    return f"pbkdf2_sha256${PBKDF2_ITERS}${salt.hex()}${dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, iters, salt, dk = stored.strip().split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(calc.hex(), dk)
    except ValueError:
        return False


def set_password(pw: str, path: Path) -> None:
    if not isinstance(pw, str) or len(pw) < 10:
        raise ValueError("password must be at least 10 characters")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(hash_password(pw) + "\n")
    path.chmod(0o600)


def ensure_cert(d: Path = TLS_DIR) -> tuple[Path, Path]:
    cert, key = d / "cert.pem", d / "key.pem"
    if not cert.exists():
        d.mkdir(parents=True, exist_ok=True)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-days", "3650", "-subj", "/CN=bulwark", "-keyout", str(key),
                        "-out", str(cert)], check=True, capture_output=True)
        key.chmod(0o600)
    return cert, key


class Sessions:
    def __init__(self):
        self.s: dict[str, tuple[float, str]] = {}      # sid -> (expiry, csrf)
        self.fails: dict[str, deque] = defaultdict(deque)

    def new(self) -> tuple[str, str]:
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.s[sid] = (time.time() + SESSION_TTL, csrf)
        return sid, csrf

    def get(self, sid: str | None) -> str | None:
        v = self.s.get(sid or "")
        if not v or v[0] < time.time():
            self.s.pop(sid or "", None)
            return None
        return v[1]

    def throttled(self, ip: str) -> bool:
        d = self.fails[ip]
        while d and d[0] < time.time() - 300:
            d.popleft()
        return len(d) >= 5

    def fail(self, ip: str):
        self.fails[ip].append(time.time())


def make_handler(daemon, sessions: Sessions, secure: bool):
    class H(BaseHTTPRequestHandler):
        timeout = 30              # drop idle keep-alive connections
        server_version = "bulwark"
        sys_version = ""

        def log_message(self, fmt, *args):
            log.debug("%s %s", self.client_address[0], fmt % args)

        def _send(self, code: int, body: bytes, ctype="application/json", headers=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
            if secure:
                self.send_header("Strict-Transport-Security", "max-age=31536000")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj, headers=None):
            self._send(code, json.dumps(obj, default=str).encode(), headers=headers)

        def _sid(self):
            for part in self.headers.get("Cookie", "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "bw_sid":
                    return v
            return None

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 1_000_000:
                raise ValueError("body too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self):
            path = self.path.split("?")[0]
            if path in ("/", "/index.html"):
                path = "/index.html"
            if not path.startswith("/api/"):
                f = (STATIC / path.lstrip("/")).resolve()
                if f.parent != STATIC.resolve() or not f.is_file():
                    return self._json(404, {"error": "not found"})
                return self._send(200, f.read_bytes(), TYPES.get(f.suffix, "application/octet-stream"))
            cmd = path[5:]
            if cmd == "mobile/snapshot":   # phone app, live view on the LAN (read-only token)
                return self._mobile_snapshot()
            if cmd == "state":
                configured = daemon.cfg["system"]["configured"]
                return self._json(200, {"configured": configured,
                                        "logged_in": sessions.get(self._sid()) is not None,
                                        "nics": [n.__dict__ for n in daemon.inv.nics] if not configured else [],
                                        "suggested": daemon.cfg["interfaces"] if not configured else {}})
            csrf = sessions.get(self._sid())
            if not csrf:
                return self._json(401, {"error": "login required"})
            if cmd == "csrf":
                return self._json(200, {"csrf": csrf})
            if cmd not in READ_CMDS:
                return self._json(404, {"error": "unknown"})
            from urllib.parse import parse_qs
            q = {k: v[0][:64] for k, v in parse_qs(self.path.partition("?")[2]).items()}
            self._json(200, daemon.api(cmd, q or None))

        def _mobile_snapshot(self):
            from . import mobile
            m = daemon.cfg["mobile"]
            auth = self.headers.get("Authorization", "")
            ip = self.client_address[0]
            if sessions.throttled(ip):
                return self._json(429, {"error": "too many attempts"})
            if not (m["enabled"] and m["token_hash"] and auth.startswith("Bearer ")
                    and hmac.compare_digest(mobile.token_hash(auth[7:].strip()), m["token_hash"])):
                sessions.fail(ip)
                return self._json(401, {"error": "not paired"})
            with daemon.lock:
                snap = mobile.snapshot(daemon, compact_to=None)
            snap["live"] = True
            self._json(200, snap)

        def do_POST(self):
            ip = self.client_address[0]
            cmd = self.path.split("?")[0][5:] if self.path.startswith("/api/") else ""
            try:
                body = self._body()
            except ValueError as e:
                return self._json(400, {"error": str(e)})
            if cmd == "setup":
                if daemon.cfg["system"]["configured"] or not daemon.setup_code:
                    return self._json(403, {"error": "already configured"})
                if sessions.throttled(ip):
                    return self._json(429, {"error": "too many attempts, wait 5 minutes"})
                if not hmac.compare_digest(str(body.get("code", "")).strip(), daemon.setup_code):
                    sessions.fail(ip)
                    return self._json(403, {"error": "wrong setup code (see the device's screen)"})
                try:
                    return self._json(200, daemon.complete_setup(body))
                except (ValueError, KeyError) as e:
                    return self._json(400, {"error": str(e)})
            if cmd == "login":
                if sessions.throttled(ip):
                    return self._json(429, {"error": "too many attempts, wait 5 minutes"})
                pw_path = daemon._pw_path()
                stored = pw_path.read_text() if pw_path.exists() else ""
                if not stored or not verify_password(str(body.get("password", "")), stored):
                    sessions.fail(ip)
                    return self._json(403, {"error": "wrong password"})
                sid, csrf = sessions.new()
                flags = "HttpOnly; SameSite=Strict; Path=/" + ("; Secure" if secure else "")
                return self._json(200, {"csrf": csrf}, {"Set-Cookie": f"bw_sid={sid}; {flags}"})
            csrf = sessions.get(self._sid())
            if not csrf:
                return self._json(401, {"error": "login required"})
            if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), csrf):
                return self._json(403, {"error": "bad CSRF token"})
            if cmd == "logout":
                sessions.s.pop(self._sid(), None)
                return self._json(200, {"ok": True})
            if cmd not in WRITE_CMDS:
                return self._json(404, {"error": "unknown"})
            try:
                self._json(200, daemon.api(cmd, body))
            except Exception as e:
                log.exception("api %s failed", cmd)
                self._json(400, {"ok": False, "message": str(e)})

    return H


class TLSServer(ThreadingHTTPServer):
    """HTTPS server that does each TLS handshake in that connection's own thread.

    Wrapping the listening socket instead makes accept() block on the handshake,
    so one idle connection (browsers pre-connect without sending anything) would
    freeze the whole GUI.
    """
    daemon_threads = True

    def __init__(self, addr, handler, ctx: ssl.SSLContext):
        self.ctx = ctx
        super().__init__(addr, handler)

    def finish_request(self, request, client_address):
        request.settimeout(15)
        try:
            tls = self.ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError) as e:
            log.debug("TLS handshake with %s failed: %s", client_address[0], e)
            return
        try:
            super().finish_request(tls, client_address)
        finally:
            try:
                tls.close()
            except OSError:
                pass


class RedirectHandler(BaseHTTPRequestHandler):
    """Plain http:// -> https:// so typing just the address works."""
    timeout = 10
    server_version = "bulwark"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        host = self.server.server_address[0]
        port = self.server.https_port
        self.send_response(301)
        self.send_header("Location", f"https://{host}" + ("" if port == 443 else f":{port}") + "/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_HEAD = do_GET
    do_POST = do_GET


def serve_redirect(bind: str, https_port: int, port: int = 80) -> None:
    while True:
        try:
            srv = ThreadingHTTPServer((bind, port), RedirectHandler)
            break
        except OSError:
            time.sleep(2)
    srv.https_port = https_port
    srv.daemon_threads = True
    srv.serve_forever()


def tls_context(cert: Path, key: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


def serve(daemon, http_port: int | None = None):
    sessions = Sessions()
    if http_port:   # development: plain HTTP, loopback only
        srv = ThreadingHTTPServer(("127.0.0.1", http_port), make_handler(daemon, sessions, False))
        log.warning("GUI (dev, plain HTTP) on http://127.0.0.1:%d", http_port)
        return srv.serve_forever()
    try:   # before listening, so the port never accepts connections it can't serve
        ctx = tls_context(*ensure_cert())
    except Exception as e:
        log.error("GUI disabled: could not set up its TLS certificate: %s", e)
        return
    m = daemon.cfg["management"]
    bind = m["gui_bind"] or netconfig.lan_ip(daemon.cfg)
    attempt = 0
    while True:   # the LAN address may take a while to appear at boot: keep trying
        try:
            srv = TLSServer((bind, m["gui_port"]), make_handler(daemon, sessions, True), ctx)
            break
        except OSError as e:
            attempt += 1
            if attempt in (1, 15) or attempt % 150 == 0:
                log.warning("GUI waiting for %s:%s to be available (%s)", bind, m["gui_port"], e)
            time.sleep(2)
    threading.Thread(target=serve_redirect, args=(bind, m["gui_port"]), daemon=True).start()
    log.info("GUI on https://%s:%d (http:// redirects there)", bind, m["gui_port"])
    srv.serve_forever()
