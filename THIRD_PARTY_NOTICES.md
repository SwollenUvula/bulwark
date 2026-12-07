# Third-party notices

Bulwark itself is released under the MIT license (see `LICENSE`). It includes, downloads or
runs alongside the work of others, listed below with their licenses. The full license and
notice texts are in the `licenses/` folder. The phone app shows the same information under
**⋮ → Open-source licenses**, and the web dashboard links to it at the bottom of every page.

## Included in the Android app (`android/bulwark.apk`)

| Component | Version | License | Copyright |
|---|---|---|---|
| Kotlin standard library | 2.2.21 | Apache-2.0 | © 2010-2024 JetBrains s.r.o. and respective authors and developers |
| JetBrains Java annotations | 13.0 | Apache-2.0 | © JetBrains s.r.o. |
| ZXing ("Zebra Crossing") core | 3.4.1 | Apache-2.0 | © 2007 ZXing authors |
| ZXing Android Embedded | 4.3.0 | Apache-2.0 | © 2012 ZXing authors, Journey Mobile |

Parts of the Kotlin standard library come from other projects:
- **ThreeTen-BP** (`kotlin.time`): BSD-3-Clause, © 2007-present Stephen Colebourne & Michael
  Nascimento Santos. See `licenses/BSD-3-Clause-ThreeTen-BP.txt`.
- **Boost** special math functions: Boost Software License 1.0, © 2001 Eric Ford & Hubert Holin.
  See `licenses/BSL-1.0-Boost.txt`.
- **GWT** (collections, © 2007-08 Google Inc.) and **Guava** (unsigned numbers, © 2011 The Guava
  Authors): Apache-2.0.

NOTICE files distributed with these components are reproduced in `licenses/NOTICE-Kotlin.txt`
and `licenses/NOTICE-ZXing.txt`. The full Apache License 2.0 is in `licenses/Apache-2.0.txt`.

## Included in the web dashboard (`bulwark/static/`)

| Component | License | Copyright |
|---|---|---|
| QR Code Generator for JavaScript (`qrcode.js`) | MIT | © 2009 Kazuhiko Arase |
| World map shapes (`world.json`, derived from Natural Earth 1:110m countries) | Public domain | Natural Earth |

The MIT license text for `qrcode.js` is in `licenses/MIT-qrcode-generator.txt` (it is also kept
at the top of the file itself).

"QR Code" is a registered trademark of DENSO WAVE INCORPORATED.

## Data downloaded by Bulwark while running

These are not stored in this repository. Each Bulwark box downloads them itself.

| Data | Source | Terms |
|---|---|---|
| IP-to-country database (attack map) | DB-IP.com "IP to Country Lite" | CC BY 4.0. Attribution: "IP geolocation by DB-IP.com" is shown on the map |
| Threat-intelligence blocklists | Spamhaus DROP, FireHOL level 1 (by default) | Each list's own terms; FireHOL aggregates lists from several providers |

## Services used

- **ntfy.sh** carries the phone app's end-to-end encrypted messages. ntfy is open-source software
  by Philipp C. Heckel (Apache-2.0 / GPL-2.0). The public ntfy.sh service has its own terms and
  limits, and you can run your own ntfy server instead.

## Software Bulwark runs on (not included in this repository)

Installed from Alpine Linux's package repositories by `tools/install-on-alpine.sh`. USB images
built with `build/` contain these packages unmodified; their licenses and source code are
available from Alpine Linux (https://pkgs.alpinelinux.org).

- **Linux kernel** and **nftables** (GPL-2.0), **Alpine Linux** base system (various
  open-source licenses), **dnsmasq** (GPL-2.0/GPL-3.0), **hostapd** (BSD-3-Clause),
  **conntrack-tools** (GPL-2.0), **Python** (PSF License). Bulwark's daemon uses only Python's
  standard library.

## Optional AI components (installed separately by you)

- **Ollama** (MIT) and the model you choose. Llama 3.2 is distributed by Meta under the
  *Llama 3.2 Community License*.
- **PyTorch** (BSD-3-Clause) for the optional GPU sidecar in `ai-sidecar/`.

## Development and build tools

The Android Gradle Plugin, Gradle and the Android SDK (Apache-2.0) build the app but are not
part of it.
