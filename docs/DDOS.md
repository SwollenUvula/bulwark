# DDoS shield and attack map

## What the shield can and can't do

**Can:** keep Bulwark and your network working through floods that fit through your internet
line: SYN floods, UDP floods, malformed-packet attacks, spoofed traffic and connection-table
exhaustion, including attacks spread over many addresses.

**Can't:** stop a flood bigger than your internet connection. That traffic jams your ISP's
equipment before it reaches you; only your ISP, or a service like Cloudflare in front of a
hosted site, can absorb it.

## How it works

![DDoS panel](screenshots/ddos-shield.png)

| Layer | Where | What it drops |
|---|---|---|
| Anti-spoofing | before connection tracking | internet packets claiming private/impossible sources (the WAN link's own network is spared, so it works behind another router) |
| Early block | before connection tracking | already-blocked and threat-intel addresses, before they cost anything |
| Malformed TCP | before connection tracking | NULL, XMAS, SYN+FIN, SYN+RST packets |
| SYN limit | before connection tracking | more than `syn_per_source` new TCP connections/s from one address |
| UDP limit | new flows only | more than `udp_per_source` new UDP flows/s from one address (downloads and video calls are unaffected) |
| Connection cap | new flows only | an address holding more than `conn_per_source` connections |

Plus kernel settings: SYN cookies, reverse-path filtering, a larger SYN backlog, shorter
half-open timeouts, and a connection table sized from your RAM.

**Attack mode.** When the shield drops more than `attack_drop_pps` packets/s, it divides every
per-source limit by `attack_factor`. It also blocks a whole /24 once 4 attacking addresses
come from it (normally 8), and sends a phone alert. After `calm_after` of quiet it relaxes and
tells you how long the attack lasted. Your LAN and management addresses are never limited or
blocked.

Measured in a lab (real Linux kernel, hping3): the shield dropped about 525,000 SYN-flood packets
a second. A normal user connecting 20 times a second during the flood got 300/300 connections
through, with a median response time of 1.1 ms.

Settings are in `[ddos]` in `/etc/bulwark/bulwark.toml`.

## Attack map

![Attack map](screenshots/attack-map.png)

The **Map** tab shows where blocked traffic, detections and blocks came from, for the last
hour, 24 hours or 7 days. It refreshes every 10 seconds, with pulsing rings for the last 30
seconds. Hover a country for its numbers and busiest addresses. The phone app shows the top 5
countries.

* Lookups are done on the box with DB-IP's free country database (about 4 MB, refreshed
  monthly from download.db-ip.com). No address is ever sent anywhere.
* Locations show where the attacking *machine* is, which is often a hijacked computer, cloud
  server or VPN, not the person.
* Floods with faked source addresses aren't plotted, since their origin is unknowable.
* Turn it off with `[geo] enabled = false`.

IP geolocation by [DB-IP.com](https://db-ip.com) (CC BY 4.0). Map shapes from
[Natural Earth](https://www.naturalearthdata.com) (public domain).
