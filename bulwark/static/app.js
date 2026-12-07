"use strict";
// Bulwark web GUI. No frameworks; all text is inserted with textContent (no HTML injection).

let CSRF = "";
const $ = (s) => document.querySelector(s);
const app = () => $("#app");

function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, "");
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}

async function api(path, body) {
  const opt = body === undefined ? {} : {
    method: "POST", body: JSON.stringify(body),
    headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
  };
  const r = await fetch("/api/" + path, { credentials: "same-origin", ...opt });
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) { showLogin(); throw new Error("login required"); }
  if (!r.ok) throw new Error(data.error || data.message || r.statusText);
  return data;
}

const ago = (ts) => {
  const s = Math.max(0, Date.now() / 1000 - ts);
  return s < 60 ? `${s | 0}s ago` : s < 3600 ? `${(s / 60) | 0}m ago` : `${(s / 3600) | 0}h ago`;
};
const dur = (s) => s < 3600 ? `${Math.ceil(s / 60)} min` : s < 86400 ? `${(s / 3600).toFixed(1)} h` : `${(s / 86400).toFixed(1)} d`;
const pct = (c) => `${Math.round(c * 100)}%`;
const card = (title, ...kids) => el("div", { class: "card" }, title ? el("h3", {}, title) : null, ...kids);
const table = (heads, rows, empty = "Nothing here yet.") =>
  rows.length ? el("table", {}, el("tr", {}, heads.map((h) => el("th", {}, h))), rows) : el("p", { class: "muted" }, empty);

const MODES = [
  ["observe", "Watch only", "AI learns and reports. Never changes anything."],
  ["suggest", "Ask me first", "AI proposes blocks and rules; you approve each one."],
  ["auto", "Protect automatically", "AI blocks clear attacks by itself (temporary, logged, reversible). New rules still need you."],
];

// ---------------- boot ----------------
async function boot() {
  const st = await api("state");
  if (!st.configured) return wizard(st);
  if (!st.logged_in) return showLogin();
  CSRF = (await api("csrf")).csrf;
  $("#nav").hidden = false;
  show("dash");
}

function show(tab) {
  document.querySelectorAll("#nav button[data-tab]").forEach((b) => b.classList.toggle("on", b.dataset.tab === tab));
  clearInterval(window._refresh);
  const fn = TABS[tab];
  const run = () => fn().catch((e) => { if (e.message !== "login required") app().replaceChildren(card("Error", e.message)); });
  run();
  if (["dash", "security", "devices", "map"].includes(tab)) window._refresh = setInterval(run, 10000);
}

// ---------------- login ----------------
function showLogin() {
  $("#nav").hidden = true;
  const pw = el("input", { type: "password", autocomplete: "current-password", autofocus: true });
  const err = el("div", { class: "err" });
  const go = async (e) => {
    e.preventDefault();
    try { CSRF = (await api("login", { password: pw.value })).csrf; $("#nav").hidden = false; show("dash"); }
    catch (x) { err.textContent = x.message; }
  };
  app().replaceChildren(el("form", { class: "card wizard", onsubmit: go },
    el("h2", {}, "Sign in"), el("label", {}, "Admin password"), pw, err,
    el("button", { type: "submit" }, "Sign in")));
}

// ---------------- first-boot wizard ----------------
function wizard(st) {
  const nics = st.nics || [];
  const wired = nics.filter((n) => !n.wireless), radios = nics.filter((n) => n.wireless);
  const s = { code: "", wan: (st.suggested.wan || [])[0] || "", lan: st.suggested.lan || [],
    wan_mode: "dhcp", wan_address: "", wan_gateway: "", lan_address: st.suggested.lan_address || "192.168.1.1/24",
    wifi: { enabled: radios.length > 0, iface: radios[0]?.name || "", ssid: "Bulwark", passphrase: "", country: "US", band: "2.4" },
    mode: "suggest", password: "", password2: "" };
  const steps = ["Welcome", "Ports", "Internet", ...(radios.length ? ["Wi-Fi"] : []), "Protection", "Password"];
  let i = 0;
  const err = el("div", { class: "err" });

  const nicLabel = (n) => `${n.name}  ${n.vendor !== "unknown" ? n.vendor : n.driver || ""}${n.speed_mbps ? ` · ${n.speed_mbps} Mb/s` : ""}${n.link ? " · cable connected" : ""}`;
  const field = (label, input) => [el("label", {}, label), input];
  const bind = (obj, key, attrs = {}) => el("input", { value: obj[key], ...attrs, oninput: (e) => (obj[key] = e.target.value) });

  const pages = {
    Welcome: () => [el("h2", {}, "Welcome to Bulwark"),
      el("p", {}, "This sets up your firewall/router in about two minutes."),
      el("p", { class: "muted" }, "Type the setup code shown on the firewall's screen (or printed when it started)."),
      ...field("Setup code", bind(s, "code", { placeholder: "123-456", autofocus: true }))],
    Ports: () => [el("h2", {}, "Which port goes to the internet?"),
      el("p", { class: "muted" }, "We guessed from which cables are plugged in. The rest become your local network."),
      ...wired.map((n) => el("label", { class: "check" },
        el("input", { type: "radio", name: "wan", checked: s.wan === n.name,
          onchange: () => { s.wan = n.name; s.lan = wired.filter((x) => x.name !== n.name).map((x) => x.name); render(); } }),
        nicLabel(n) + (s.wan === n.name ? "  ← Internet (WAN)" : "  · Local network (LAN)"))),
      wired.length ? null : el("p", { class: "err" }, "No wired network ports detected.")],
    Internet: () => [el("h2", {}, "How do you connect to the internet?"),
      el("select", { onchange: (e) => { s.wan_mode = e.target.value; render(); } },
        [["dhcp", "Automatic (cable/fibre modem, most common)"], ["static", "Static IP from my provider"], ["pppoe", "PPPoE (DSL with username)"]]
          .map(([v, t]) => el("option", { value: v, selected: s.wan_mode === v }, t))),
      ...(s.wan_mode === "static" ? [...field("IP address (e.g. 203.0.113.10/24)", bind(s, "wan_address")),
        ...field("Gateway", bind(s, "wan_gateway"))] : []),
      ...field("Local network address of this router", bind(s, "lan_address"))],
    "Wi-Fi": () => [el("h2", {}, "Wi-Fi"),
      el("label", { class: "check" }, el("input", { type: "checkbox", checked: s.wifi.enabled,
        onchange: (e) => { s.wifi.enabled = e.target.checked; render(); } }), "Create a Wi-Fi network"),
      ...(s.wifi.enabled ? [...field("Network name", bind(s.wifi, "ssid")),
        ...field("Wi-Fi password (8+ characters)", bind(s.wifi, "passphrase", { type: "password" })),
        ...field("Country code", bind(s.wifi, "country", { maxlength: 2 }))] : [])],
    Protection: () => [el("h2", {}, "How should the AI protect you?"),
      el("div", { class: "modes" }, MODES.map(([m, t, d]) => el("button", { type: "button", class: "mode" + (s.mode === m ? " on" : ""),
        onclick: () => { s.mode = m; render(); } }, el("b", {}, t), el("span", { class: "muted" }, d)))),
      el("p", { class: "muted" }, "You can change this any time.")],
    Password: () => [el("h2", {}, "Choose an admin password"),
      ...field("Password (10+ characters)", bind(s, "password", { type: "password", autocomplete: "new-password" })),
      ...field("Repeat password", bind(s, "password2", { type: "password", autocomplete: "new-password" }))],
  };

  async function next() {
    err.textContent = "";
    const name = steps[i];
    if (name === "Welcome" && !/^\d{3}-\d{3}$/.test(s.code.trim())) return (err.textContent = "Code looks like 123-456.");
    if (name === "Ports" && !s.wan) return (err.textContent = "Pick the internet port.");
    if (name === "Wi-Fi" && s.wifi.enabled && s.wifi.passphrase.length < 8) return (err.textContent = "Wi-Fi password needs 8+ characters.");
    if (name === "Password") {
      if (s.password.length < 10) return (err.textContent = "Use at least 10 characters.");
      if (s.password !== s.password2) return (err.textContent = "Passwords don't match.");
      try {
        const body = { ...s, wifi: radios.length ? s.wifi : null };
        const r = await api("setup", body);
        app().replaceChildren(card("All set!", el("p", {}, "Your firewall is running. If this router's address changed, reconnect your computer's cable, then open:"),
          el("p", {}, el("a", { href: r.gui }, r.gui))));
      } catch (x) { err.textContent = x.message; }
      return;
    }
    i++; render();
  }

  function render() {
    app().replaceChildren(el("form", { class: "card wizard", onsubmit: (e) => { e.preventDefault(); next(); } },
      el("div", { class: "steps" }, steps.map((_, n) => el("span", { class: n <= i ? "on" : "" }))),
      ...pages[steps[i]](), err,
      el("div", { class: "row" },
        i ? el("button", { type: "button", class: "ghost", onclick: () => { i--; render(); } }, "Back") : el("span"),
        el("button", { type: "submit" }, i === steps.length - 1 ? "Finish" : "Next"))));
  }
  render();
}

// ---------------- tabs ----------------
const TABS = {
  async dash() {
    const st = await api("status");
    $("#host").textContent = st.hostname + (st.live_usb ? " · running from USB" : "");
    rollbackBanner(st.rollback_pending);
    const lvl = st.analyst.level;
    app().replaceChildren(
      el("h2", {}, "Overview"),
      el("div", { class: "grid" },
        stat(st.blocks, "attackers blocked now"), stat(st.pending, "waiting for your approval"),
        stat(st.intel_entries.toLocaleString(), "known-bad networks blocked"),
        stat(MODES.find((m) => m[0] === st.mode)[1], "protection mode")),
      card("Protection mode", modePicker(st.mode)),
      st.analyst.enabled ? card("AI analyst", el("p", {}, el("span", { class: "pill " + ({ high: "bad", medium: "warn", none: "ok", low: "ok" }[lvl] || "") }, `threat level: ${lvl}`)),
        el("p", {}, st.analyst.summary || "Waiting for the first analysis…")) : null,
      card("Internet & network",
        el("p", {}, `Internet port: ${st.interfaces.wan.join(", ") || "—"} (${st.interfaces.wan_mode})`),
        el("p", {}, `Local network: ${st.interfaces.lan.join(", ") || "—"} · router address ${st.interfaces.lan_address}`)),
    );
  },

  async devices() {
    const { leases } = await api("leases");
    app().replaceChildren(el("h2", {}, "Connected devices"), card(null,
      table(["Name", "IP address", "MAC", "Lease ends"], leases.map((l) =>
        el("tr", {}, el("td", {}, l.name || "(unnamed)"), el("td", {}, l.ip), el("td", {}, l.mac),
          el("td", {}, new Date(l.expires * 1000).toLocaleString()))), "No devices have connected yet.")));
  },

  async security() {
    const [{ proposals }, { blocks }, { findings }, dd] = await Promise.all([api("proposals"), api("blocks"), api("findings"), api("ddos_status")]);
    const pending = proposals.filter((p) => p.status === "pending");
    const act = (cmd, args) => async () => { try { const r = await api(cmd, args); if (r.ok === false) alert(r.message); } catch (e) { alert(e.message); } TABS.security(); };
    const ipIn = el("input", { placeholder: "IP address to block" });
    app().replaceChildren(
      el("h2", {}, "Security"),
      ddosCard(dd),
      card(`Needs your approval (${pending.length})`, table(["What", "Why", "Confidence", "From", ""], pending.map((p) =>
        el("tr", {}, el("td", {}, describe(p)), el("td", {}, p.reason), el("td", {}, pct(p.confidence)),
          el("td", {}, el("span", { class: "pill" }, p.source)),
          el("td", {}, el("div", { class: "row" }, el("button", { class: "small", onclick: act("approve", { id: p.id }) }, "Approve"),
            el("button", { class: "small ghost", onclick: act("reject", { id: p.id }) }, "Dismiss"))))), "Nothing to approve. 👍")),
      card(`Blocked right now (${blocks.length})`, table(["IP address", "Unblocks in", ""], blocks.map((b) =>
        el("tr", {}, el("td", {}, b.ip), el("td", {}, dur(b.ttl)),
          el("td", {}, el("button", { class: "small ghost", onclick: act("unblock", { ip: b.ip }) }, "Unblock")))), "No one is blocked."),
        el("div", { class: "row" }, ipIn, el("button", { onclick: () => act("block", { ip: ipIn.value.trim(), ttl: "1d" })() }, "Block for 1 day"))),
      card("Recent detections", table(["When", "Type", "Source", "Details", "Confidence"], findings.slice(0, 50).map((f) =>
        el("tr", {}, el("td", {}, ago(f.ts)), el("td", {}, f.kind.replace(/_/g, " ")), el("td", {}, f.src || "—"),
          el("td", {}, f.detail), el("td", {}, pct(f.confidence)))), "No threats detected yet.")),
    );
  },

  async router() {
    const { config: c } = await api("get_config");
    const hw = await api("hardware");
    const err = el("div", { class: "err" });
    const inp = (obj, key, attrs = {}) => el("input", { value: obj[key] ?? "", ...attrs, oninput: (e) => (obj[key] = attrs.type === "number" ? +e.target.value : e.target.value) });
    const fwdRows = () => c.forward.map((f, n) => el("tr", {},
      el("td", {}, el("select", { onchange: (e) => (f.proto = e.target.value) }, ["tcp", "udp"].map((p) => el("option", { selected: f.proto === p }, p)))),
      el("td", {}, inp(f, "port", { type: "number" })), el("td", {}, inp(f, "to")), el("td", {}, inp(f, "to_port", { type: "number" })),
      el("td", {}, inp(f, "comment")), el("td", {}, el("button", { class: "small ghost", onclick: () => { c.forward.splice(n, 1); draw(); } }, "✕"))));
    const radios = hw.nics.filter((n) => n.wireless);
    async function save() {
      err.textContent = "";
      try {
        const r = await api("save_config", { config: c, confirm_timeout: 90 });
        if (r.ok) TABS.dash().then(() => show("dash"));
      } catch (e) { err.textContent = e.message; }
    }
    function draw() {
      app().replaceChildren(el("h2", {}, "Router settings"),
        card("Internet (WAN)",
          el("label", {}, "Connection type"), el("select", { onchange: (e) => { c.interfaces.wan_mode = e.target.value; draw(); } },
            ["dhcp", "static", "pppoe"].map((m) => el("option", { selected: c.interfaces.wan_mode === m }, m))),
          ...(c.interfaces.wan_mode === "static" ? [el("label", {}, "Address (CIDR)"), inp(c.interfaces, "wan_address"),
            el("label", {}, "Gateway"), inp(c.interfaces, "wan_gateway")] : [])),
        card("Local network (LAN)",
          el("label", {}, "Router address (CIDR)"), inp(c.interfaces, "lan_address"),
          el("label", { class: "check" }, el("input", { type: "checkbox", checked: c.interfaces.dhcp_server,
            onchange: (e) => (c.interfaces.dhcp_server = e.target.checked) }), "Hand out addresses (DHCP server)"),
          el("div", { class: "row" }, inp(c.interfaces.dhcp_range, 0), inp(c.interfaces.dhcp_range, 1))),
        radios.length ? card("Wi-Fi",
          el("label", { class: "check" }, el("input", { type: "checkbox", checked: c.wifi.enabled,
            onchange: (e) => { c.wifi.enabled = e.target.checked; if (!c.wifi.iface) c.wifi.iface = radios[0].name; draw(); } }), "Wi-Fi access point on"),
          ...(c.wifi.enabled ? [el("label", {}, "Network name"), inp(c.wifi, "ssid"),
            el("label", {}, "Password"), inp(c.wifi, "passphrase", { type: "password" }),
            el("label", {}, "Band"), el("select", { onchange: (e) => (c.wifi.band = e.target.value) },
              ["2.4", "5"].map((b) => el("option", { selected: c.wifi.band === b }, b))),
            el("label", {}, "Country"), inp(c.wifi, "country", { maxlength: 2 })] : [])) : null,
        card("Port forwarding", table(["Proto", "Outside port", "To device", "Device port", "Note", ""], fwdRows(), "No port forwards."),
          el("p", {}, el("button", { class: "ghost", onclick: () => { c.forward.push({ proto: "tcp", port: 8080, to: "192.168.1.10", to_port: 80, comment: "" }); draw(); } }, "+ Add port forward"))),
        el("p", { class: "muted" }, "Saving applies immediately. If you lose access, the router undoes the change by itself after 90 seconds unless you press Keep."),
        err, el("button", { onclick: save }, "Save & apply"));
    }
    draw();
  },

  async ai() {
    const st = await api("status");
    app().replaceChildren(el("h2", {}, "AI & GPU acceleration"),
      card("Built-in AI engine", el("p", {}, "Always on, runs on any processor. It learns your normal traffic per hour of day, detects scans, brute-force, floods and anomalies, and adapts as your network changes.")),
      card("GPU neural model",
        st.gpu_devices.length ? table(["GPU", "Driver", "Compute", "Ready"], st.gpu_devices.map((g) =>
          el("tr", {}, el("td", {}, `${g.vendor} (${g.pci_id})`), el("td", {}, g.driver || "none"), el("td", {}, g.compute),
            el("td", {}, el("span", { class: "pill " + (g.ready ? "ok" : "warn") }, g.ready ? "yes" : "driver needed"))))) :
          el("p", { class: "muted" }, "No GPU detected. Add an NVIDIA, AMD or Intel GPU to enable deep-learning traffic scoring."),
        el("p", {}, "Scorer status: ", el("span", { class: "pill " + (st.gpu ? "ok" : "") }, st.gpu ? "online" : st.gpu === false ? "offline" : "not started"))),
      card("AI analyst (local language model)",
        el("p", {}, st.analyst.enabled ? "Enabled. It summarises traffic and proposes rules; you approve everything it suggests." :
          "Off. Enable it in /etc/bulwark/bulwark.toml ([analyst] enabled = true) with Ollama or llama.cpp running on this box or your LAN.")));
  },

  async hw() {
    const [h, d] = await Promise.all([api("hardware"), api("disks")]);
    app().replaceChildren(el("h2", {}, "Hardware"),
      el("div", { class: "grid" }, stat(h.arch, "architecture"), stat(h.cpu_count, "CPU cores"), stat(`${(h.ram_mb / 1024).toFixed(1)} GB`, "memory"),
        stat(h.board_vendor, h.board_name)),
      card("CPU", h.cpu_model),
      card("Network cards", table(["Name", "Vendor", "Driver", "Bus", "Speed", "Link"], h.nics.map((n) =>
        el("tr", {}, el("td", {}, n.name + (n.wireless ? " (Wi-Fi)" : "")), el("td", {}, `${n.vendor} ${n.notes}`), el("td", {}, n.driver),
          el("td", {}, n.bus), el("td", {}, n.speed_mbps ? `${n.speed_mbps} Mb/s` : "—"),
          el("td", {}, el("span", { class: "pill " + (n.link ? "ok" : "") }, n.link ? "up" : "down")))))),
      h.unsupported_nics.length ? card("⚠ Network cards without a driver", el("p", {}, h.unsupported_nics.join(", ")),
        el("p", { class: "muted" }, "Please report these PCI IDs so support can be added.")) : null,
      d.live_usb ? installCard(d.disks) : card("Storage", el("p", {}, "Installed on an internal disk.")));
  },

  async phone() {
    const st = await api("mobile_status");
    const out = el("div", {});
    const pairBtn = el("button", { onclick: async () => {
      if (st.enabled && !confirm("Pair a new phone? The phone that is paired now will stop receiving updates.")) return;
      try { const r = await api("mobile_pair", {}); showQR(out, r.uri); }
      catch (e) { out.replaceChildren(el("p", { class: "err" }, e.message)); }
    } }, st.enabled ? "Pair a different phone" : "Pair my phone");
    const status = st.enabled ? [
      el("p", {}, el("b", {}, "Paired. "), st.last_ok ? `Last update reached the relay ${ago(st.last_ok)}.` : "Waiting for the first update…"),
      st.last_error ? el("p", { class: "err" }, `Relay problem: ${st.last_error}`) : null,
      el("p", { class: "muted" }, `${st.sent_today} of ${st.daily_limit} relay messages used today · dashboard snapshot every ${st.snapshot_interval}, alerts within about a minute.`),
      el("button", { class: "ghost", onclick: async () => {
        if (!confirm("Unpair the phone? It will stop receiving updates.")) return;
        await api("mobile_unpair", {}); TABS.phone(); } }, "Unpair")] :
      [el("p", { class: "muted" }, "No phone paired.")];
    app().replaceChildren(el("h2", {}, "Phone app"),
      card("See Bulwark on your phone, from anywhere",
        el("p", {}, "No port forwarding or VPN. Bulwark sends an encrypted dashboard snapshot every few minutes, plus instant alerts, through a free public relay (" + st.relay + "). The relay only ever sees scrambled data: the key is in the QR code and never leaves your network."),
        el("p", {}, "When your phone is on Bulwark's own network, the app switches to a live view that updates every few seconds."),
        el("ol", {}, el("li", {}, "Install the Bulwark app on your Android phone (Android 9 or newer)."),
          el("li", {}, "Press the button below, then scan the QR code with the app.")),
        ...status, el("p", {}, pairBtn), out));
  },
  async map() {
    const [world, g] = await Promise.all([loadWorld(), api("geo_map?window=" + (window._mapWin || "24h"))]);
    app().replaceChildren(attackMap(world, g));
  },

  async log() {
    const { audit } = await api("audit");
    app().replaceChildren(el("h2", {}, "Activity log"), card(null, table(["When", "Event", "Details"], audit.map((a) => {
      const { ts, event, ...rest } = a;
      return el("tr", {}, el("td", {}, ago(ts)), el("td", {}, event), el("td", {}, el("code", {}, JSON.stringify(rest).slice(0, 220))));
    }))));
  },
};

function installCard(disks) {
  const msg = el("p", {});
  let chosen = disks[0]?.name || "";
  const confirmIn = el("input", { placeholder: "type the disk name to confirm" });
  return card("Running from USB",
    el("p", {}, "Everything works from the USB drive, and your settings are saved to it. You can keep it this way, or install to an internal disk for a little more speed and so the USB stick can be removed."),
    disks.length ? [el("label", {}, "Internal disk (it will be ERASED)"),
      el("select", { onchange: (e) => (chosen = e.target.value) }, disks.map((x) => el("option", { value: x.name }, `${x.name} · ${x.size} · ${x.model}`))),
      el("label", {}, "Confirm"), confirmIn,
      el("p", {}, el("button", { class: "bad", onclick: async () => {
        try { const r = await api("install", { disk: chosen, confirm: confirmIn.value.trim() }); msg.textContent = r.message; }
        catch (e) { msg.textContent = e.message; } } }, "Install to disk"))] :
      el("p", { class: "muted" }, "No internal disks found."), msg);
}

function showQR(box, uri) {
  const qr = qrcode(0, "M");
  qr.addData(uri);
  qr.make();
  const n = qr.getModuleCount(), cell = 6, pad = 4, size = (n + pad * 2) * cell;
  const cv = el("canvas", { width: size, height: size, class: "qr" });
  const g = cv.getContext("2d");
  g.fillStyle = "#fff"; g.fillRect(0, 0, size, size); g.fillStyle = "#000";
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) g.fillRect((c + pad) * cell, (r + pad) * cell, cell, cell);
  const link = el("input", { readonly: true, value: uri, onclick: (e) => e.target.select() });
  box.replaceChildren(el("p", {}, el("b", {}, "Scan this with the Bulwark app."), " Keep it private: anyone with this code can view your dashboard. Leave this page once you've scanned it."),
    cv, el("details", {}, el("summary", {}, "Can't scan? Copy the pairing link instead"), link));
}

const fmt = (n) => Math.round(n).toLocaleString();
const plural = (n, one, many = one + "s") => `${fmt(n)} ${n === 1 ? one : many}`;

function sparkline(points, w = 520, h = 70) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`); svg.setAttribute("class", "spark");
  svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "Packets dropped per second, recent history");
  svg.setAttribute("preserveAspectRatio", "none");
  if (points.length < 2) return svg;
  const max = Math.max(1, ...points.map((p) => p[1]));
  const xy = points.map((p, i) => [(i / (points.length - 1)) * w, h - 4 - (p[1] / max) * (h - 8)]);
  const area = document.createElementNS(NS, "path");
  area.setAttribute("d", `M0,${h} ` + xy.map(([x, y]) => `L${x.toFixed(1)},${y.toFixed(1)}`).join(" ") + ` L${w},${h} Z`);
  area.setAttribute("class", "spark-area");
  const line = document.createElementNS(NS, "path");
  line.setAttribute("d", xy.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" "));
  line.setAttribute("class", "spark-line");
  svg.append(area, line);
  return svg;
}

function ddosCard(d) {
  const state = !d.armed ? el("span", { class: "pill" }, "Off") :
    d.attack ? el("span", { class: "pill bad" }, `UNDER ATTACK · since ${ago(d.attack_since)}`) :
      el("span", { class: "pill ok" }, "Armed · all quiet");
  const L = d.limits;
  return el("div", { class: "card" + (d.attack ? " attack" : "") },
    el("div", { class: "row spread" }, el("h3", {}, "DDoS shield"), state),
    d.error ? el("p", { class: "err" }, `Can't read the shield's counters: ${d.error}`) : null,
    el("div", { class: "grid tight" },
      stat(fmt(d.drop_pps), "packets/s being dropped now"),
      stat(fmt(d.peak_pps), "peak since start"),
      stat(fmt(d.layers.reduce((a, l) => a + l.total, 0)), "packets dropped in total")),
    sparkline(d.history),
    table(["Layer", "Dropping now", "Total"], d.layers.map((l) => el("tr", {},
      el("td", {}, l.label), el("td", {}, `${fmt(l.pps)}/s`), el("td", {}, fmt(l.total))))),
    el("p", { class: "muted" },
      `Each internet address may open ${L.syn_per_source} new connections/s, start ${L.udp_per_source} UDP flows/s and hold ${L.conn_per_source} connections. ` +
      (d.attack ? "These limits are tightened while the attack lasts." : `Above ${fmt(L.attack_drop_pps)} drops/s the shield tightens them automatically.`) +
      " Your own network and management devices are never limited."),
    d.top_sources?.length ? el("details", {}, el("summary", {}, "Busiest sources in the last few seconds"),
      table(["Address", "Events"], d.top_sources.map(([ip, n]) => el("tr", {}, el("td", {}, ip), el("td", {}, fmt(n)))))) : null);
}

let WORLD = null;
async function loadWorld() {
  if (!WORLD) WORLD = await (await fetch("/world.json", { credentials: "same-origin" })).json();
  return WORLD;
}
const flag = (cc) => /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0))) : "";
const countryName = (() => {
  let dn = null;
  try { dn = new Intl.DisplayNames(["en"], { type: "region" }); } catch (e) { /* old browser */ }
  return (cc, fallback) => fallback || (dn ? dn.of(cc) : cc);
})();

function attackMap(world, g) {
  const NS = "http://www.w3.org/2000/svg";
  const mk = (tag, attrs) => { const e = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); return e; };
  const C = g.countries || {};
  const score = (r) => r.hits + 20 * r.blocks + 5 * r.findings;
  const max = Math.max(1, ...Object.values(C).map(score));
  const level = (r) => Math.sqrt(score(r) / max);                       // 0..1; sqrt keeps big and small sources apart
  const byCC = Object.fromEntries(world.countries.map((c) => [c.cc, c]));
  const tip = el("div", { class: "maptip", hidden: true });

  const svg = mk("svg", { viewBox: `0 0 ${world.w} ${world.h}`, class: "worldmap", role: "img",
    "aria-label": "World map of where blocked traffic and attacks came from" });
  const land = mk("g", {}), dots = mk("g", {}), pulses = mk("g", {});
  for (const c of world.countries) {
    const r = C[c.cc];
    const p = mk("path", { d: c.d, class: "land" + (r ? " hot" : "") });
    if (r) p.style.setProperty("--lvl", (0.18 + 0.82 * level(r)).toFixed(3));
    p.addEventListener("mousemove", (e) => showTip(e, c, r));
    p.addEventListener("mouseleave", () => (tip.hidden = true));
    land.append(p);
  }
  for (const [cc, r] of Object.entries(C)) {
    const c = byCC[cc]; if (!c) continue;
    const rad = 2.5 + 11 * Math.sqrt(score(r) / max);
    const dot = mk("circle", { cx: c.x, cy: c.y, r: rad.toFixed(1), class: "dot" + (r.blocks ? " blocked" : "") });
    dot.addEventListener("mousemove", (e) => showTip(e, c, r));
    dot.addEventListener("mouseleave", () => (tip.hidden = true));
    dots.append(dot);
  }
  const nowS = Date.now() / 1000;
  for (const ev of (g.recent || []).filter((e) => nowS - e.ts < 30)) {
    const c = byCC[ev.cc]; if (!c) continue;
    const ring = mk("circle", { cx: c.x, cy: c.y, r: 4, class: "pulse " + ev.kind });
    ring.style.animationDelay = `${(Math.random() * 1.5).toFixed(2)}s`;
    pulses.append(ring);
  }
  svg.append(land, dots, pulses);

  function showTip(e, c, r) {
    const box = svg.getBoundingClientRect();
    tip.replaceChildren(el("b", {}, `${flag(c.cc)} ${countryName(c.cc, c.name)}`),
      r ? el("div", {}, `${plural(r.hits, "blocked attempt")} · ${plural(r.blocks, "address", "addresses")} blocked · ${plural(r.findings, "detection")}`)
        : el("div", { class: "muted" }, "Nothing from here in this period"),
      ...(r?.ips || []).map(([ip, n]) => el("div", { class: "mono" }, `${ip}  ×${fmt(n)}`)));
    tip.style.left = `${Math.min(e.clientX - box.left + 14, box.width - 260)}px`;
    tip.style.top = `${e.clientY - box.top + 14}px`;
    tip.hidden = false;
  }

  const ranked = Object.entries(C).sort((a, b) => b[1].hits - a[1].hits || score(b[1]) - score(a[1]));
  const maxHits = Math.max(1, ...ranked.map(([, r]) => r.hits));
  const win = g.window;
  const winBtn = (w, label) => el("button", { class: "small" + (w === win ? "" : " ghost"),
    onclick: () => { window._mapWin = w; TABS.map(); } }, label);
  const totals = ranked.reduce((t, [, r]) => [t[0] + r.hits, t[1] + r.blocks, t[2] + r.findings], [0, 0, 0]);
  const status = !g.enabled ? "The attack map is turned off ([geo] enabled = false)." :
    g.error && !g.ready ? `Map data couldn't be loaded: ${g.error}` :
    !g.ready ? "Downloading the country database (about 4 MB, once a month)…" : null;

  return el("div", {},
    el("div", { class: "row spread" }, el("h2", {}, "Where attacks come from"),
      el("div", { class: "row seg" }, winBtn("1h", "Last hour"), winBtn("24h", "24 hours"), winBtn("7d", "7 days"))),
    status ? el("div", { class: "card" }, el("p", {}, status)) : null,
    el("div", { class: "grid tight" },
      stat(fmt(totals[0]), "blocked connection attempts"), stat(fmt(totals[1]), "addresses blocked"),
      stat(fmt(ranked.length), "countries")),
    el("div", { class: "card mapcard" }, el("div", { class: "mapwrap" }, svg, tip),
      el("div", { class: "legend muted" }, el("span", { class: "sw lo" }), "fewer", el("span", { class: "sw hi" }), "more attacks",
        el("span", { class: "sw dotb" }), "addresses blocked", el("span", { class: "sw ring" }), "in the last 30 s")),
    card("Top countries", table(["", "Country", "Blocked attempts", "Blocked addresses", "Detections", "Busiest address"],
      ranked.slice(0, 15).map(([cc, r]) => el("tr", {}, el("td", {}, flag(cc)), el("td", {}, countryName(cc, byCC[cc]?.name)),
        el("td", {}, el("div", { class: "barcell" }, (() => { const b = el("span", { class: "bar" }); b.style.width = `${Math.max(2, 100 * r.hits / maxHits).toFixed(0)}%`; return b; })(), fmt(r.hits))),
        el("td", {}, fmt(r.blocks)), el("td", {}, fmt(r.findings)), el("td", { class: "mono" }, r.ips[0]?.[0] || "—"))),
      "No attacks from the internet in this period.")),
    el("p", { class: "muted small" },
      "Locations are approximate and show where the attacking machine is, which is often a hijacked computer, server or VPN, not the person behind it. " +
      "Floods with faked source addresses are dropped by the DDoS shield and not plotted, because their origin is unknowable. " +
      "Country lookups happen on this box; no address is sent anywhere. " + g.attribution + ". Map: Natural Earth."));
}

function stat(v, k) { return el("div", { class: "card stat" }, el("div", { class: "v" }, v), el("div", { class: "k" }, k)); }

function describe(p) {
  if (p.kind === "block") return `Block ${p.target} for ${dur(p.params.ttl)}`;
  if (p.kind === "ratelimit") return `Rate-limit ${p.params.proto}/${p.params.port} to ${p.params.rate} per address`;
  if (p.kind === "tune") return `Set ${p.target} = ${p.params.value}`;
  return `${p.kind} ${p.target}`;
}

function modePicker(cur) {
  return el("div", { class: "modes" }, MODES.map(([m, t, d]) => el("button", { type: "button", class: "mode" + (cur === m ? " on" : ""),
    onclick: async () => { await api("set_mode", { mode: m }); TABS.dash(); } }, el("b", {}, t), el("span", { class: "muted" }, d))));
}

function rollbackBanner(deadline) {
  const b = $("#banner");
  if (!deadline) { b.hidden = true; return; }
  const left = Math.max(0, Math.round(deadline - Date.now() / 1000));
  b.replaceChildren(el("span", {}, `New settings applied. They will be undone in ${left}s unless you keep them.`),
    el("button", { onclick: async () => { await api("confirm", {}); b.hidden = true; } }, "Keep these settings"));
  b.hidden = false;
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("#nav button[data-tab]").forEach((b) => b.addEventListener("click", () => show(b.dataset.tab)));
  $("#logout").addEventListener("click", async () => { await api("logout", {}).catch(() => {}); location.reload(); });
  boot().catch((e) => app().replaceChildren(card("Error", e.message)));
});
