# Bulwark on your phone

See Bulwark's dashboard and get security alerts on Android, **from anywhere**, with **no port
forwarding, no VPN and no Google services**.

![Live dashboard](screenshots/phone-live.png) ![Alert](screenshots/phone-alert.png)

## Install

1. Update Bulwark on the box (`git -C /root/bulwark pull && sh /root/bulwark/tools/install-on-alpine.sh && rc-service bulwarkd restart`).
2. On your phone, download **[bulwark.apk](https://github.com/SwollenUvula/bulwark/raw/main/android/bulwark.apk)**
   and open it. Android asks to allow installs from your browser: allow it (just this once).
   Needs Android 9 or newer.
3. In the Bulwark web dashboard, open the **Phone** tab and press **Pair my phone**.
4. In the app, press **Scan QR code**. Done.

Tip: the app offers "Get alerts on time". Accept it, or Android may hold alerts back while the
phone is asleep.

## How it works without opening a port

```
 Bulwark box ──HTTPS POST──▶  relay (ntfy.sh)  ◀──HTTPS stream── phone
      (outgoing only)          sees only noise          (outgoing only)
```

Both ends only make *outgoing* connections to a free public relay ([ntfy.sh](https://ntfy.sh)),
so nothing on your network is exposed. Every message is encrypted on the box with
**ChaCha20-Poly1305**, using a 256-bit key that only travels in the QR code. The relay, and anyone
watching it, sees random bytes on a random channel name. The phone throws away anything that
doesn't decrypt, so nobody can send it fake alerts either.

* **Alerts** (automatic blocks, approvals Bulwark needs, compromised devices, flood attacks,
  safety-mode events) arrive within about a minute.
* **Dashboard snapshots** go out every 10 minutes (`[mobile] snapshot_interval`).
* **Live mode**: when the phone is on Bulwark's own LAN, the app reads the dashboard straight
  from the box every 5 seconds. It uses a **read-only** token and only trusts Bulwark's exact TLS
  certificate (its fingerprint is pinned from the QR code).

The free relay allows about 250 messages a day per internet connection. Bulwark budgets 200
(`[mobile] daily_limit`) and always keeps 40 in reserve for alerts. If the relay ever says
"slow down", Bulwark waits as long as it asks and keeps the alerts queued.

## Privacy and control

* The app can only **view**. Approving, blocking and settings stay in the web dashboard.
* **Pair a different phone** or **Unpair** on the Phone tab makes a fresh key, channel and token,
  and the old phone goes dark immediately.
* You can run your own relay ([self-hosted ntfy](https://docs.ntfy.sh/install/)) and set
  `[mobile] relay = "https://your-server"` before pairing.

## Building the app yourself

```
cd android
gradle assembleRelease      # needs JDK 17+ and the Android SDK (platform 36)
```

Without `android/keystore.properties` the release build comes out unsigned. Sign it with your own
key (see `app/build.gradle.kts`). An APK signed with a different key can't update this one:
uninstall first.
