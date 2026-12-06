# The adaptive AI engine

## Three layers

1. **Built-in engine (always on, any CPU).** Signature-free detectors plus a
   self-learning model of your traffic.
2. **GPU neural scorer (optional).** An autoencoder that scores every host's
   behaviour each interval. See `ai-sidecar/`.
3. **Local AI analyst (optional).** A language model running on your own
   hardware that reads traffic summaries, explains them in plain English and
   proposes rules.

All three produce *findings*. Only the engine turns findings into actions, and
it applies the same guardrails whatever the source.

## How it learns and adapts

- **Seasonal baseline.** For each metric (new connections, drops, distinct
  sources, per-NIC throughput) it keeps a running mean and variance for each
  hour of the day, so 9am-Monday traffic is compared with other 9am-Mondays,
  not with 3am.
- **Adapts to legitimate change.** The baseline keeps learning, so a new
  service, a new office or a growing household becomes "normal" over days.
- **Resists poisoning.** Samples flagged anomalous are learned about 25× more
  slowly, and are clipped to ±3σ, so an attacker can't quickly teach the model
  that an attack is normal.
- **Reputation with memory.** Each source's score decays (10-minute half-life).
  Repeat offenders get exponentially longer blocks (1h, 4h, 16h … max 7 days).
- **Escalation.** Detectors report again whenever an attack doubles in size, so
  a scan that starts small and grows moves from "suggest" to "block".
- **Writes new rules.** If many different addresses hit the same service
  (a distributed attack), the engine proposes a per-address rate-limit rule
  for that port. If the connection table is filling up, it proposes resizing it.
- **Threat intelligence.** Spamhaus DROP and FireHOL level 1 are refreshed
  every 12h. Private/reserved/allowlisted ranges are stripped first. LAN devices
  that try to reach listed addresses are flagged as possibly compromised.

## Modes

| Mode | Behaviour |
|---|---|
| `observe` (Watch only) | Learns and reports; changes nothing. |
| `suggest` (Ask me first) | Every action is a proposal you approve. Default. |
| `auto` (Protect automatically) | Blocks with confidence ≥ 0.85 apply instantly (temporary); everything else is a proposal. |

## GPU acceleration

Install any supported GPU, run the `bulwark-ai` container (see
`ai-sidecar/README.md`) and Bulwark detects it automatically (`[accel] gpu =
"auto"`). The GUI's **AI & GPU** tab shows detected GPUs, driver state and
scorer status.

| Vendor | Runtime |
|---|---|
| NVIDIA (GeForce, RTX, Jetson via L4T) | CUDA (PyTorch) |
| AMD Radeon / Instinct | ROCm (PyTorch) |
| Intel Arc / iGPU | XPU (PyTorch) |
| Rockchip RK3588 NPU | detected; RKNN backend planned |
| None | CPU PyTorch (works, slower) |

If the sidecar stops, Bulwark logs it once and carries on with the CPU engine.

## Local AI analyst

```toml
[analyst]
enabled = true
endpoint = "http://127.0.0.1:11434"   # Ollama, llama.cpp server, vLLM (OpenAI-compatible)
model = "llama3.1:8b"
interval = "5m"
```

- Only numbers, IPs and ports are sent; no packet payloads or hostnames.
- Endpoints must be on the box or the LAN unless `allow_remote = true`.
- Output is parsed strictly: only `block` (valid IP) and `ratelimit` (valid
  port and rate) actions survive; anything else is discarded.
- LLM proposals are never applied automatically, even in auto mode.
