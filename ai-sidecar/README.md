# bulwark-ai: optional GPU traffic scorer

A neural network (autoencoder) that learns each network's normal per-host
behaviour and scores every host in real time. It keeps learning, so it adapts
to new traffic. It learns only from traffic that looks normal, which makes it
hard to "teach" that an attack is fine.

Bulwark's base OS is Alpine Linux (musl). GPU vendor libraries (CUDA, ROCm)
need glibc, so the scorer runs in a container:

| GPU | How to run |
|---|---|
| NVIDIA | `podman run -d --name bulwark-ai --gpus all --network host -v /var/lib/bulwark:/var/lib/bulwark bulwark-ai:nvidia` |
| AMD | `podman run -d --name bulwark-ai --device /dev/kfd --device /dev/dri --network host -v /var/lib/bulwark:/var/lib/bulwark bulwark-ai:rocm` |
| Intel Arc / iGPU | install PyTorch with XPU support and run `sidecar.py` directly |
| None | `pip install torch` (CPU) and run `sidecar.py` directly; works, just slower |

Build an image: `podman build -f Dockerfile.nvidia -t bulwark-ai:nvidia .`

It listens on `127.0.0.1:8471` only. Set `[accel] gpu = "on"` in
`bulwark.toml` (the default `"auto"` uses it whenever it's reachable).

Findings from the GPU model go through the same guardrails as everything
else. In `auto` mode, a score ≥ `accel.gpu_threshold` (default 0.9) can cause
a temporary block, but never of allowlisted, management or LAN addresses.
