#!/usr/bin/env python3
"""bulwark-ai: GPU-accelerated traffic scorer for Bulwark.

An autoencoder learns what normal per-host behaviour looks like (unsupervised:
no labelled attack data needed) and keeps learning online, so it adapts as
your network changes. Hosts it cannot reconstruct well are unusual; their
error is calibrated to a 0..1 score against recent history.

Runs on NVIDIA (CUDA), AMD (ROCm), Intel (XPU), Apple (MPS) or CPU via PyTorch.
Listens on 127.0.0.1:8471 only. bulwarkd POSTs /score every interval.
"""
import json
import os
import threading
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import torch
from torch import nn

PORT = int(os.environ.get("BULWARK_AI_PORT", "8471"))
STATE = os.environ.get("BULWARK_AI_STATE", "/var/lib/bulwark/ai-model.pt")
WARMUP = int(os.environ.get("BULWARK_AI_WARMUP", "2000"))  # rows before scoring


def pick_device() -> torch.device:
    if torch.cuda.is_available():                 # NVIDIA CUDA and AMD ROCm builds
        return torch.device("cuda")
    if hasattr(torch, "xpu") and torch.xpu.is_available():
        return torch.device("xpu")
    if torch.backends.mps.is_available():
        return torch.device("mps")
    return torch.device("cpu")


class AE(nn.Module):
    def __init__(self, d: int):
        super().__init__()
        self.enc = nn.Sequential(nn.Linear(d, 32), nn.ReLU(), nn.Linear(32, 4))
        self.dec = nn.Sequential(nn.Linear(4, 32), nn.ReLU(), nn.Linear(32, d))

    def forward(self, x):
        return self.dec(self.enc(x))


class Scorer:
    def __init__(self):
        self.dev = pick_device()
        self.model = None
        self.opt = None
        self.mean = self.std = None
        self.seen = 0
        self.errors = deque(maxlen=20000)   # recent reconstruction errors, for calibration
        self.lock = threading.Lock()

    def _init(self, d):
        self.model = AE(d).to(self.dev)
        self.opt = torch.optim.Adam(self.model.parameters(), lr=1e-3)
        if os.path.exists(STATE):
            try:
                s = torch.load(STATE, map_location=self.dev)
                if s["d"] == d:
                    self.model.load_state_dict(s["model"])
                    self.mean, self.std, self.seen = s["mean"].to(self.dev), s["std"].to(self.dev), s["seen"]
                    self.errors.extend(s["errors"])
            except Exception as e:
                print("could not load saved model:", e)

    def save(self):
        if self.model is None:
            return
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        torch.save({"d": self.model.enc[0].in_features, "model": self.model.state_dict(), "mean": self.mean.cpu(),
                    "std": self.std.cpu(), "seen": self.seen, "errors": list(self.errors)}, STATE)

    def score(self, rows: dict) -> dict:
        if not rows:
            return {}
        keys = list(rows)
        x = torch.tensor([rows[k] for k in keys], dtype=torch.float32, device=self.dev)
        with self.lock:
            if self.model is None:
                self._init(x.shape[1])
            if self.mean is None:
                self.mean, self.std = x.mean(0), x.std(0, unbiased=False) + 1e-3
            # slowly track feature scale
            self.mean = 0.99 * self.mean + 0.01 * x.mean(0)
            self.std = 0.99 * self.std + 0.01 * (x.std(0, unbiased=False) + 1e-3)
            z = (x - self.mean) / self.std
            self.model.eval()
            with torch.no_grad():
                err = ((self.model(z) - z) ** 2).mean(1)
            ready = self.seen >= WARMUP and len(self.errors) > 200
            if ready:
                hist = torch.tensor(list(self.errors), device=self.dev)
                scores = (hist.unsqueeze(0) < err.unsqueeze(1)).float().mean(1)   # empirical CDF
            else:
                scores = torch.zeros_like(err)
            # Learn online, but only from rows that look normal (resists poisoning).
            normal = scores < 0.95
            if normal.any():
                self.model.train()
                self.opt.zero_grad()
                loss = ((self.model(z[normal]) - z[normal]) ** 2).mean()
                loss.backward()
                self.opt.step()
            self.errors.extend(err[normal].tolist())
            self.seen += len(keys)
            if self.seen % 50000 < len(keys):
                self.save()
        return {k: round(float(s), 4) for k, s in zip(keys, scores)}


SCORER = Scorer()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"device": str(SCORER.dev), "seen": SCORER.seen})
        self._send(404, {})

    def do_POST(self):
        if self.path != "/score":
            return self._send(404, {})
        n = int(self.headers.get("Content-Length") or 0)
        if n > 16 * 1024 * 1024:
            return self._send(413, {})
        body = json.loads(self.rfile.read(n))
        rows = {k: v for k, v in body.get("rows", {}).items()
                if isinstance(v, list) and all(isinstance(f, (int, float)) for f in v)}
        self._send(200, {"device": str(SCORER.dev), "scores": SCORER.score(rows)})


if __name__ == "__main__":
    print(f"bulwark-ai on 127.0.0.1:{PORT}, device={SCORER.dev}")
    try:
        ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
    finally:
        SCORER.save()
