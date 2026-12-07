# Bulwark: an adaptive open-source firewall/router OS

Bulwark turns almost any computer into a secure home or office **firewall and
router**. It boots straight from a USB flash drive and is set up from a web
browser in about two minutes. A built-in AI engine learns what normal looks like
on your network and adapts as new traffic and new threats appear.

- **Boots from USB, runs from USB.** Flash the image, plug it in, boot. Bulwark
  runs from RAM and saves your settings back onto the USB stick. Or install it
  to an internal disk with one click.
- **Easy web GUI.** A first-boot wizard (internet port, Wi-Fi, password,
  protection level), then a dashboard: threats, blocked attackers, connected
  devices, port forwarding, Wi-Fi, hardware.
- **Full router.** DHCP, static IP or PPPoE internet; NAT; DHCP/DNS server;
  IPv6; several LAN ports bridged into one network; Wi-Fi access point
  (WPA2/WPA3); port forwarding.
- **Adaptive AI security.** Detects port scans, brute force, floods, traffic
  anomalies and LAN devices talking to known-bad hosts; learns your traffic per
  hour of day; proposes new rules when attacks change. Optional **GPU** neural
  scoring and a **local AI analyst** that explains threats in plain English.
- **Wide hardware support.** Intel/AMD PCs, 64-bit and 32-bit ARM, and RISC-V,
  using the mainline Linux kernel and *all* network/Wi-Fi firmware. Auto-tunes
  for your CPU count, RAM and network cards. See [docs/HARDWARE.md](docs/HARDWARE.md).

## Quick start (users)

1. **Download or build an image.** Use `bulwark-<date>-x86_64-usb.img` for a
   normal PC, or the `-rpi` image for a Raspberry Pi.
2. **Write it to a USB drive (4 GB+).** Windows/macOS/Linux: use
   [balenaEtcher](https://etcher.balena.io/) or Rufus (DD mode). Linux/macOS
   terminal: `sudo ./tools/write-usb.sh bulwark-…-usb.img`.
3. **Boot the firewall machine from the USB.** It needs at least two network
   ports, or one port plus a USB Ethernet adapter. Pick the USB drive in the
   boot menu (usually F12, F11, F8 or Esc).
4. The screen shows **a web address and a setup code**. Plug a laptop into a
   LAN port, open the address (normally `https://192.168.1.1`), accept the
   self-signed certificate warning once, and follow the wizard.

That's it. Your settings live on the USB stick. To install permanently, open
**Hardware → Install to disk** in the GUI, or run `bulwark-install`.

## DDoS shield and attack map

Kernel-level flood protection: anti-spoofing, per-source limits and an automatic "under
attack" mode that tightens limits and alerts your phone. A live **world map** shows where
attacks come from, with country lookups done on the box. See [docs/DDOS.md](docs/DDOS.md).

![Attack map](docs/screenshots/attack-map.png)

## Phone app

Watch Bulwark from your Android phone, anywhere, with **no port forwarding or VPN**: instant
alerts plus an end-to-end encrypted dashboard, relayed through a free public service. Download
[`android/bulwark.apk`](https://github.com/SwollenUvula/bulwark/raw/main/android/bulwark.apk),
then pair it from the **Phone** tab. See [docs/PHONE.md](docs/PHONE.md).

## How it's built

```
┌──────────────────────────── Web GUI (HTTPS) ── bulwarkctl (CLI) ───────────────────┐
│                                   bulwarkd                                          │
│  monitors ──> detectors ──> findings ──> ENGINE + GUARDRAILS ──> nftables / config  │
│  kernel log   port scan     (builtin,     observe / suggest / auto                  │
│  conntrack    brute force    GPU model,   never blocks LAN/mgmt/allowlist           │
│  NIC counters flood, intel   LLM analyst) TTLs, rate limits, audit log, rollback    │
│               self-learning baseline                                                │
├──────────────────── Alpine Linux (musl, OpenRC), mainline LTS kernel ───────────────┤
│        nftables · dnsmasq · hostapd · ppp · chrony · openssh · all NIC firmware     │
└──────────── x86_64 · aarch64 · armv7 · riscv64 ── USB live (diskless) or disk ──────┘
```

Read more:
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, data flow, safety model
- [docs/AI_ENGINE.md](docs/AI_ENGINE.md): how the AI learns and adapts, and GPU/LLM add-ons
- [docs/HARDWARE.md](docs/HARDWARE.md): CPUs, boards, NICs, Wi-Fi, GPUs
- [docs/BUILDING.md](docs/BUILDING.md): building images for each architecture

## Developing

The daemon is pure-Python standard library (3.11+), so it runs on every
architecture with no compiled dependencies.

```bash
python3 -m pytest -q                                   # 37 tests
python3 tools/simulate.py > /tmp/traffic.jsonl         # synthetic attack traffic
BULWARK_STATE=/tmp/bw python3 -m bulwark.daemon --dry-run -c examples/dev.toml \
    --replay /tmp/traffic.jsonl --gui-http 8080        # GUI at http://127.0.0.1:8080
```

`--dry-run` never touches the firewall or the network. `bulwarkctl render -c
examples/dev.toml` prints the generated nftables ruleset.

## Status

Early (0.1). The daemon, engine, GUI, router configuration and build tooling
are complete and tested on x86_64 Linux; the ruleset validates with
`nft -c`. Images have not yet been boot-tested on real hardware. Please
report results, especially for unusual NICs and boards.

## License

MIT. See [LICENSE](LICENSE).

Bulwark builds on other people's open-source work and data (Kotlin, ZXing, qrcode.js, Natural
Earth, DB-IP, Alpine Linux, Ollama and more). [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
lists each one with its license, and the full texts are in [licenses/](licenses/). The web
dashboard links to them at the bottom of every page, and the phone app shows them under
⋮ → Open-source licenses. After changing any of these files, run `tools/gen-notices.py`.
