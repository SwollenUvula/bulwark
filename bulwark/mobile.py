"""Phone app support: end-to-end encrypted dashboard + alerts via a relay.

Bulwark connects *out* to a relay (default: the free, open-source ntfy.sh) and
publishes encrypted messages to a random topic. The phone app subscribes to
the same topic. Nothing connects in, so no port forwarding or VPN is needed.

Security
  - ChaCha20-Poly1305 (RFC 8439) with a 256-bit key that only exists in this
    config file and on the paired phone (shared once, by QR code). The relay
    sees only random-looking bytes; tampered or forged messages fail the
    authentication tag and are ignored by the app.
  - View-only: the phone never sends anything to Bulwark through the relay.
  - On the local network the app can also read a live snapshot directly over
    HTTPS, pinned to this Bulwark's certificate, with a read-only token.

Budget (ntfy.sh free tier: ~250 messages/day, 4 KB each)
  - one dashboard snapshot every `snapshot_interval` (default 10 minutes)
  - alerts batched at most once a minute, from a reserved share of the budget
  - a hard daily cap (`daily_limit`, default 200) below the relay's limit
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
import ssl
import struct
import threading
import time
import urllib.error
import urllib.request
import zlib
from pathlib import Path
from urllib.parse import quote, urlencode

from . import config

log = logging.getLogger("bulwark.mobile")

VERSION = 1
MAX_BODY = 4096                    # ntfy.sh message size limit
MAX_PLAINTEXT = (MAX_BODY // 4) * 3 - 1 - 12 - 16 - 8   # after base64 + header + tag, with margin
ALERT_RESERVE = 40                 # messages per day kept back for alerts
ALERT_MIN_GAP = 60                 # seconds between alert batches
TOPIC_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


# --------------------------------------------------------------------------
# ChaCha20-Poly1305 (RFC 8439), pure Python: the standard library has no AEAD
# cipher, and Bulwark must run on every architecture without compiled deps.
# Messages are a few KB every few minutes, so speed is not a concern.
# --------------------------------------------------------------------------

def _rotl(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter(s: list, a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
             *struct.unpack("<8I", key), counter & 0xFFFFFFFF, *struct.unpack("<3I", nonce)]
    w = state[:]
    for _ in range(10):
        _quarter(w, 0, 4, 8, 12); _quarter(w, 1, 5, 9, 13)
        _quarter(w, 2, 6, 10, 14); _quarter(w, 3, 7, 11, 15)
        _quarter(w, 0, 5, 10, 15); _quarter(w, 1, 6, 11, 12)
        _quarter(w, 2, 7, 8, 13); _quarter(w, 3, 4, 9, 14)
    return struct.pack("<16I", *((x + y) & 0xFFFFFFFF for x, y in zip(w, state)))


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha20_block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)


def poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16] + b"\x01"
        acc = (acc + int.from_bytes(block, "little")) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _mac_data(aad: bytes, ct: bytes) -> bytes:
    pad = lambda b: b"\x00" * (-len(b) % 16)
    return aad + pad(aad) + ct + pad(ct) + struct.pack("<QQ", len(aad), len(ct))


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20_xor(key, 1, nonce, plaintext)
    return ct + poly1305(otk, _mac_data(aad, ct))


def aead_decrypt(key: bytes, nonce: bytes, data: bytes, aad: bytes = b"") -> bytes:
    if len(data) < 16:
        raise ValueError("ciphertext too short")
    ct, tag = data[:-16], data[-16:]
    otk = chacha20_block(key, 0, nonce)[:32]
    if not secrets.compare_digest(poly1305(otk, _mac_data(aad, ct)), tag):
        raise ValueError("authentication failed")
    return chacha20_xor(key, 1, nonce, ct)


# ------------------------------- envelope ---------------------------------

def _aad(topic: str) -> bytes:
    return f"bulwark-v{VERSION}|{topic}".encode()


def seal(key: bytes, topic: str, obj: dict) -> str:
    """JSON -> zlib -> ChaCha20-Poly1305 -> base64 text (fits one relay message)."""
    plain = zlib.compress(json.dumps(obj, separators=(",", ":"), default=str).encode(), 9)
    if len(plain) > MAX_PLAINTEXT:
        raise ValueError(f"message too large ({len(plain)} bytes compressed)")
    nonce = secrets.token_bytes(12)
    blob = bytes([VERSION]) + nonce + aead_encrypt(key, nonce, plain, _aad(topic))
    return base64.b64encode(blob).decode()


def open_sealed(key: bytes, topic: str, text: str) -> dict:
    blob = base64.b64decode(text)
    if not blob or blob[0] != VERSION:
        raise ValueError("unknown message version")
    plain = aead_decrypt(key, blob[1:13], blob[13:], _aad(topic))
    return json.loads(zlib.decompress(plain))


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def cert_pin(cert_path: Path) -> str:
    """SHA-256 of the GUI certificate (DER), for the app to pin."""
    der = ssl.PEM_cert_to_DER_cert(Path(cert_path).read_text())
    return hashlib.sha256(der).hexdigest()


# ------------------------------- snapshot ---------------------------------

def snapshot(daemon, compact_to: int | None = MAX_PLAINTEXT) -> dict:
    """The dashboard, trimmed until it fits one relay message."""
    st = daemon.api("status")
    e = daemon.engine
    now = time.time()
    from . import netconfig
    findings = [[round(f.ts), f.kind, f.src or "", f.detail[:120], round(f.confidence, 2)]
                for f in list(e.findings)[-40:]][::-1]
    pending = [[p.id, p.kind, p.target, p.reason[:120], p.confidence, p.source]
               for p in e.proposals.values() if p.status == "pending"][::-1]
    blocks = sorted(([ip, ttl] for ip, ttl in e.active_blocks(now)), key=lambda b: -b[1])
    feats = daemon.last_interval[0] if getattr(daemon, "last_interval", None) else {}
    snap = {
        "t": "snap", "v": VERSION, "ts": round(now), "host": st["hostname"], "mode": st["mode"],
        "blocks_n": len(blocks), "pending_n": len(pending), "intel": st["intel_entries"],
        "devices": len(netconfig.leases()), "gpu": st["gpu"],
        "analyst": {"on": st["analyst"]["enabled"], "level": st["analyst"]["level"],
                    "summary": st["analyst"]["summary"][:400]},
        "rate": {k: round(v, 1) for k, v in feats.items() if k in ("new_conns", "drops", "unique_srcs")},
        "blocks": blocks[:25], "pending": pending[:10], "findings": findings[:20],
        "geo": daemon.geo.top(86400, now) if getattr(daemon, "geo", None) else [],
        "ddos": ({"attack": daemon.shield.attack, "pps": round(sum(daemon.shield.rates.values())),
                  "since": round(daemon.shield.attack_since)} if getattr(daemon, "shield", None) else {}),
    }
    if compact_to:
        # Drop the least important detail until it fits one relay message.
        for key in ("findings", "blocks", "pending", "findings", "blocks"):
            while len(zlib.compress(json.dumps(snap, separators=(",", ":")).encode(), 9)) > compact_to \
                    and snap[key]:
                snap[key] = snap[key][: len(snap[key]) // 2] if len(snap[key]) > 1 else []
        if len(zlib.compress(json.dumps(snap, separators=(",", ":")).encode(), 9)) > compact_to:
            snap["analyst"]["summary"] = snap["analyst"]["summary"][:120]
    return snap


# --------------------------------- alerts ---------------------------------

def alert_for(rec: dict) -> dict | None:
    """Turn an audit record into a phone alert (or None if it isn't alert-worthy)."""
    ev = rec.get("event")
    if ev == "block":
        how = "automatically" if rec.get("auto") else ("by you" if "approved" in str(rec.get("reason", ""))
                                                       or rec.get("reason") == "manual" else "")
        return {"title": f"Blocked {rec['ip']}", "body": f"{rec.get('reason', '')} ({how})".strip(),
                "level": "info"}
    if ev == "proposal":
        what = {"block": f"block {rec.get('target')}", "ratelimit": f"rate-limit {rec.get('target')}",
                "tune": f"change {rec.get('target')}"}.get(rec.get("kind"), rec.get("kind"))
        return {"title": "Bulwark needs your approval", "body": f"Suggested: {what}. {rec.get('reason', '')}",
                "level": "action"}
    if ev == "finding" and rec.get("kind") in ("intel_contact", "syn_flood"):
        return {"title": "Possible compromised device" if rec["kind"] == "intel_contact" else "Flood attack",
                "body": rec.get("detail", ""), "level": "warning"}
    if ev == "ddos_attack":
        return {"title": "Under attack: DDoS shield tightened",
                "body": f"Dropping about {rec.get('drop_pps', 0):,} packets/s"
                        + (f", mostly {rec['kind'].lower()}" if rec.get("kind") else "")
                        + ". Per-source limits are tighter until it stops.", "level": "warning"}
    if ev == "ddos_calm":
        return {"title": "Attack over", "body": f"Lasted about {rec.get('minutes', 0)} min, peak "
                f"{rec.get('peak_pps', 0):,} packets/s dropped. Limits are back to normal.", "level": "info"}
    if ev in ("failsafe", "rollback"):
        return {"title": "Firewall safety mode" if ev == "failsafe" else "Settings rolled back",
                "body": rec.get("error", "A change was undone automatically."), "level": "warning"}
    return None


# -------------------------------- publisher --------------------------------

class MobileRelay:
    def __init__(self, daemon):
        self.d = daemon
        self.lock = threading.Lock()
        self.queue: list[dict] = []
        self.next_snapshot = 0.0
        self.last_alert = 0.0
        self.day = ""
        self.sent_today = 0
        self.last_ok: float | None = None
        self.last_error = ""
        self.busy = False
        self.paused_until = 0.0        # relay said 429: wait as long as it asks

    @property
    def cfg(self) -> dict:
        return self.d.cfg["mobile"]

    @property
    def active(self) -> bool:
        m = self.cfg
        return bool(m["enabled"] and m["topic"] and m["key"])

    # audit listener
    def on_audit(self, rec: dict) -> None:
        if not self.active:
            return
        a = alert_for(rec)
        if a:
            a["ts"] = round(rec.get("ts", time.time()))
            with self.lock:
                self.queue.append(a)
                del self.queue[:-20]   # keep the newest 20

    def _count(self) -> bool:
        today = time.strftime("%Y-%m-%d", time.gmtime())
        if today != self.day:
            self.day, self.sent_today = today, 0
        return True

    def tick(self, now: float | None = None) -> None:
        if not self.active or self.busy:
            return
        now = now or time.time()
        if now < self.paused_until:
            return
        self._count()
        limit = int(self.cfg["daily_limit"])
        with self.lock:
            due_alerts = self.queue and now - self.last_alert >= ALERT_MIN_GAP and self.sent_today < limit
            if due_alerts:
                batch, self.queue = self.queue[:], []
        if due_alerts:
            msg = {"t": "alert", "v": VERSION, "ts": round(now), "host": self.d.cfg["system"]["hostname"],
                   "items": batch[-8:], "more": max(0, len(batch) - 8)}
            self.last_alert = now
            self._send_async(msg)
            return
        if now >= self.next_snapshot and self.sent_today < limit - ALERT_RESERVE:
            self.next_snapshot = now + config.parse_duration(self.cfg["snapshot_interval"])
            try:
                msg = snapshot(self.d)
            except Exception as ex:   # never let the phone feature disturb the firewall
                log.warning("snapshot failed: %s", ex)
                return
            self._send_async(msg)

    def _requeue(self, msg: dict) -> None:
        """Undelivered alerts go back in the queue (snapshots aren't worth retrying: a newer one follows)."""
        if msg.get("t") == "alert":
            with self.lock:
                self.queue[:0] = msg.get("items", [])
                del self.queue[:-20]

    def _send_async(self, msg: dict) -> None:
        self.busy = True
        self.sent_today += 1
        threading.Thread(target=self._send, args=(msg,), daemon=True).start()

    def _send(self, msg: dict) -> None:
        try:
            m = self.cfg
            body = seal(b64url_decode(m["key"]), m["topic"], msg)
            if self.d.dry_run:
                self.last_ok = time.time()
                return
            req = urllib.request.Request(
                f"{m['relay'].rstrip('/')}/{m['topic']}", data=body.encode(), method="POST",
                headers={"User-Agent": "bulwark-firewall", "X-Firebase": "no", "Content-Type": "text/plain"})
            with urllib.request.urlopen(req, timeout=20) as r:
                r.read(2048)
            self.last_ok, self.last_error = time.time(), ""
        except urllib.error.HTTPError as ex:
            self._requeue(msg)
            if ex.code == 429:
                try:
                    wait = float(ex.headers.get("Retry-After", "600"))
                except ValueError:
                    wait = 600.0
                wait = min(max(wait, 60.0), 86400.0)
                self.paused_until = time.time() + wait
                self.last_error = f"relay is rate-limiting this connection; trying again in {round(wait / 60)} min"
            else:
                self.last_error = f"relay answered HTTP {ex.code}"
            log.warning("relay publish failed: %s", self.last_error)
        except Exception as ex:
            self._requeue(msg)
            self.last_error = str(ex)[:200]
            log.warning("relay publish failed: %s", ex)
        finally:
            self.busy = False

    def status(self) -> dict:
        m = self.cfg
        return {"enabled": self.active, "relay": m["relay"], "sent_today": self.sent_today,
                "daily_limit": m["daily_limit"], "snapshot_interval": m["snapshot_interval"],
                "last_ok": self.last_ok, "last_error": self.last_error,
                "paused_until": self.paused_until, "queued_alerts": len(self.queue)}


def new_pairing(cfg: dict, cert: Path | None, local_url: str) -> tuple[dict, str]:
    """Fresh topic/key/token (this unpairs any previous phone). Returns (mobile cfg, pairing URI)."""
    topic = "bw" + secrets.token_urlsafe(30).replace("-", "x").replace("_", "y")[:38]
    key = secrets.token_bytes(32)
    token = secrets.token_urlsafe(32)
    m = dict(cfg["mobile"], enabled=True, topic=topic, key=b64url(key), token_hash=token_hash(token))
    params = {"v": VERSION, "r": m["relay"], "t": topic, "k": b64url(key), "n": cfg["system"]["hostname"],
              "l": local_url, "a": token}
    if cert and Path(cert).exists():
        params["p"] = cert_pin(cert)
    return m, "bulwark://pair?" + urlencode(params, quote_via=quote)
