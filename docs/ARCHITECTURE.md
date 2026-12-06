# Architecture

## Components (`bulwark/`)

| Module | Role |
|---|---|
| `config.py` | Loads/validates `/etc/bulwark/bulwark.toml`. Every value that reaches nftables or a shell is validated here (interface names, ports, CIDRs, rates, comments). |
| `hardware.py` | Inventory from `/sys` and `/proc`: arch, CPU, RAM, board (DMI on PCs, device tree on ARM/RISC-V), NICs with driver and vendor, NICs *without* a driver, GPUs/NPUs. Picks WAN/LAN on first boot. |
| `tuning.py` | Plans and applies per-machine tuning: conntrack size from RAM, RPS for single-queue NICs, ring buffers, LRO off, known driver quirks (e1000e, r8169, igc). |
| `netconfig.py` | Writes `/etc/network/interfaces` (bridge, DHCP/static/PPPoE), dnsmasq (DHCP, DNS, IPv6 RA), hostapd (Wi-Fi). |
| `ruleset.py` | Renders the nftables ruleset; atomically replaces only Bulwark's tables. Includes a fail-safe ruleset. |
| `nft.py` | Runs nft; **commit-confirm**: changes from the GUI roll back automatically unless confirmed. |
| `monitor.py` | Event sources: kernel log (dropped packets), conntrack (new connections), NIC counters, JSONL replay. |
| `detectors.py` | Port scan, brute force, SYN flood, threat-intel contact; seasonal self-learning baseline. |
| `engine.py` | Reputation scores → proposals or actions, behind guardrails. Audit log. |
| `accel.py` | Optional GPU neural scorer client and local LLM analyst. |
| `threatintel.py` | Blocklist feeds, sanitised (private/reserved/allowlisted ranges removed). |
| `daemon.py` | `bulwarkd`: ties it all together; first-boot setup; API used by GUI and CLI. |
| `webui.py`, `static/` | HTTPS GUI. |
| `cli.py` | `bulwarkctl`. |

## Packet path

```
WAN ─▶ input/forward chains
         1. loopback, invalid
         2. management hosts → SSH/GUI      (anti-lockout: before any AI block)
         3. @block (AI/manual, with TTL)    unless @allowlist
         4. @intel (threat feeds)           unless @allowlist
         5. established/related
         6. ICMP/ICMPv6 essentials (rate-limited echo)
         7. LAN services (DNS/DHCP/NTP), WAN DHCP client
         8. AI-added rate limits, user allow rules / port forwards
         9. log (rate-limited) → monitor → drop
```

## Safety model

The AI can never make your network *less* reachable to you, and never more
exposed:

- **It can only restrict.** Engine actions are temporary blocks, rate limits
  and bounded sysctl changes. Nothing the AI does opens a port.
- **Protected addresses.** Management networks, the allowlist, the router's own
  addresses, loopback/link-local/multicast and (by default) all private ranges
  cannot be blocked: guardrails refuse it, and the ruleset checks the allowlist too.
- **Anti-lockout.** Management access is accepted before any block set is consulted.
- **Bounded.** Every automatic block has a TTL (1h → 4h → 16h … capped at 7d).
  Global cap on actions per minute and on concurrent blocks.
- **Human in the loop for structure.** New rules and tuning are always proposals,
  even in auto mode. LLM suggestions always need approval.
- **Rollback.** GUI config changes revert after 90 s unless you click "Keep".
  If a ruleset fails to load, a fail-safe ruleset keeps LAN management access.
- **Audit.** Every finding, proposal, block and approval goes to `audit.jsonl`
  and the GUI's Log tab.
- **Kill switch.** Switching to "Watch only" stops all automatic action immediately.

## Live USB (diskless) mode

Alpine's diskless mode loads the system into RAM from the boot media. Bulwark's
`bulwark-media.start` finds the boot USB at first boot, sets it as the `lbu`
save location and package cache, and the daemon runs `lbu commit` whenever you
save settings (and hourly for learned state). The USB image is FAT32, so this
works on UEFI and BIOS machines. A plain ISO written to USB boots, but cannot
save settings (ISO9660 is read-only), which is why the build produces a `-usb.img`.

## Phone relay (`bulwark/mobile.py`, `android/`)

`MobileRelay` listens to the audit log (`Audit.listeners`) and turns notable events into alerts
(batched, at most one relay message a minute). Each `tick()` also publishes a dashboard snapshot
every `snapshot_interval`. Messages are zlib-compressed JSON, sealed with ChaCha20-Poly1305
(a pure-Python RFC 8439 implementation, so there are no new dependencies). The AAD is
`bulwark-v1|<topic>` and each message is trimmed to fit ntfy's 4 KB limit. The relay is publish-only and
outbound. `GET /api/mobile/snapshot` is the read-only live view for the app on the LAN; its bearer
token is stored as a hash. Pairing (`mobile_pair`) rotates topic, key and token together. See
[PHONE.md](PHONE.md).
