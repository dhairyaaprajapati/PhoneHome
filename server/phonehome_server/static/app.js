/* PhoneHome dashboard. Plain JavaScript, no build step.
   Security notes: data from the phone is only ever inserted with textContent (never innerHTML),
   every state-changing request carries the per-session CSRF token, and the page runs under a
   strict Content Security Policy (scripts and styles from this server only). */
(() => {
  "use strict";

  const state = {
    me: null,
    csrf: null,
    devices: [],
    selectedId: null,
    detail: null,
    deviceAlerts: [],
    unread: 0,
    settings: null,
    pairing: null,
    signals: null,
    sheetView: null,
  };

  // ---------------------------------------------------------------- helpers
  const $ = (selector, root = document) => root.querySelector(selector);

  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") el.className = value;
      else if (key === "text") el.textContent = value;
      else if (key === "dataset") Object.assign(el.dataset, value);
      else if (key.startsWith("on") && typeof value === "function") el.addEventListener(key.slice(2), value);
      else el.setAttribute(key, value === true ? "" : String(value));
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      el.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return el;
  }

  function svg(paths, cls) {
    const ns = "http://www.w3.org/2000/svg";
    const el = document.createElementNS(ns, "svg");
    el.setAttribute("viewBox", "0 0 20 20");
    el.setAttribute("class", cls);
    el.setAttribute("aria-hidden", "true");
    for (const d of paths) {
      const path = document.createElementNS(ns, "path");
      path.setAttribute("d", d);
      el.append(path);
    }
    return el;
  }
  const ICONS = {
    pass: ["M4 10.5l4 4 8-9"],
    warn: ["M10 4v8", "M10 15.5v.5"],
    fail: ["M5 5l10 10", "M15 5L5 15"],
    unknown: ["M7.5 7.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .8-1 1.5v.7", "M10 15.5v.5"],
  };

  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  function ago(ts) {
    if (!ts) return "never";
    const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
    if (s < 10) return "just now";
    if (s < 60) return `${s} s ago`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m} min ago`;
    const hrs = Math.floor(m / 60);
    if (hrs < 48) return `${hrs} h ago`;
    return `${Math.floor(hrs / 24)} days ago`;
  }

  function duration(seconds) {
    const m = Math.max(0, Math.floor(seconds / 60));
    if (m < 60) return `${m} min`;
    const hrs = Math.floor(m / 60);
    return hrs < 48 ? `${hrs} h ${m % 60} min` : `${Math.floor(hrs / 24)} days`;
  }

  function clock(ts) {
    return new Date(ts * 1000).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  }

  function timeEl(ts) {
    const el = h("time", { dataset: { ts: String(ts || 0) } }, ago(ts));
    if (ts) {
      el.setAttribute("datetime", new Date(ts * 1000).toISOString());
      el.title = new Date(ts * 1000).toLocaleString();
    }
    return el;
  }
  setInterval(() => {
    document.querySelectorAll("time[data-ts]").forEach((el) => { el.textContent = ago(Number(el.dataset.ts)); });
    if (state.detail) renderLostBand();
  }, 5000);

  const fmtLat = (v) => `${Math.abs(v).toFixed(5)}° ${v >= 0 ? "N" : "S"}`;
  const fmtLon = (v) => `${Math.abs(v).toFixed(5)}° ${v >= 0 ? "E" : "W"}`;

  function debounce(fn, ms) {
    let timer = null;
    return () => { clearTimeout(timer); timer = setTimeout(fn, ms); };
  }

  function errorText(data, status) {
    if (data && typeof data.detail === "string") return data.detail;
    if (data && Array.isArray(data.detail) && data.detail.length) {
      const first = data.detail[0];
      const field = Array.isArray(first.loc) ? first.loc[first.loc.length - 1] : "";
      return field ? `${field}: ${first.msg}` : first.msg;
    }
    return `Request failed (${status})`;
  }

  async function api(path, options = {}) {
    const method = options.method || "GET";
    const headers = { Accept: "application/json" };
    if (options.body !== undefined) headers["Content-Type"] = "application/json";
    if (method !== "GET" && state.csrf) headers["X-CSRF-Token"] = state.csrf;
    const response = await fetch(path, {
      method, headers, credentials: "same-origin",
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
    let data = null;
    try { data = await response.json(); } catch (_) { data = null; }
    if (!response.ok) {
      const error = new Error(errorText(data, response.status));
      error.status = response.status;
      error.data = data;
      throw error;
    }
    return data;
  }

  function toast(title, body, severity = "info") {
    const el = h("div", { class: `toast ${severity}`, role: severity === "critical" ? "alert" : "status" },
      h("strong", { text: title }), body ? h("span", { text: body }) : null);
    const zone = $("#toasts");
    zone.append(el);
    while (zone.children.length > 3) zone.firstElementChild.remove();
    setTimeout(() => el.remove(), severity === "critical" ? 12000 : 6000);
  }

  const deviceName = (id) => (state.devices.find((d) => d.id === id) || {}).name || "Phone";
  const selected = () => (state.detail ? state.detail.device : null);

  // ------------------------------------------------------- sign-in screens
  function showAuth(title, intro, fields, submitLabel, onSubmit) {
    $("#app").hidden = true;
    $("#auth").hidden = false;
    $("#auth-title").textContent = title;
    $("#auth-intro").textContent = intro;
    const form = $("#auth-form");
    form.replaceChildren();
    for (const f of fields) {
      form.append(h("label", { class: "field" }, h("span", { text: f.label }),
        h("input", { name: f.name, type: f.type || "text", autocomplete: f.autocomplete || "off", required: true,
          inputmode: f.inputmode, maxlength: f.maxlength, spellcheck: "false", autocapitalize: "off" }),
        f.hint ? h("span", { class: "hint", text: f.hint }) : null));
    }
    const error = h("p", { class: "form-error", role: "alert" });
    const button = h("button", { class: "btn primary", type: "submit", text: submitLabel });
    form.append(error, button);
    form.onsubmit = async (event) => {
      event.preventDefault();
      error.textContent = "";
      const values = Object.fromEntries(new FormData(form).entries());
      button.disabled = true;
      try { await onSubmit(values, error); } catch (e) { error.textContent = e.message; } finally { button.disabled = false; }
    };
    const first = form.querySelector("input");
    if (first) first.focus();
  }

  function showSetup() {
    showAuth("Set up your dashboard",
      "Paste the one-time setup token from the server window, then choose your sign-in details.",
      [
        { name: "token", label: "Setup token", hint: "Printed when the server first started. Also saved in data/SETUP_TOKEN.txt." },
        { name: "username", label: "Username", autocomplete: "username" },
        { name: "password", label: "Password", type: "password", autocomplete: "new-password", hint: "At least 10 characters. A few random words work well." },
      ],
      "Create account",
      async (values) => {
        const result = await api("/api/setup", { method: "POST", body: values });
        state.csrf = result.csrf_token;
        await enterApp();
      });
  }

  function showLogin(withCode = false, remembered = {}) {
    const fields = [
      { name: "username", label: "Username", autocomplete: "username" },
      { name: "password", label: "Password", type: "password", autocomplete: "current-password" },
    ];
    if (withCode) fields.push({ name: "totp", label: "Authenticator code", inputmode: "numeric", maxlength: 6, autocomplete: "one-time-code" });
    showAuth("Sign in", withCode ? "Enter the 6-digit code from your authenticator app." : "Your phone's location and controls are behind this sign-in.",
      fields, "Sign in",
      async (values, errorEl) => {
        try {
          const result = await api("/api/login", { method: "POST", body: values });
          state.csrf = result.csrf_token;
          await enterApp();
        } catch (e) {
          if (e.data && e.data.totp_required && !withCode) {
            showLogin(true, values);
            return;
          }
          errorEl.textContent = e.message;
        }
      });
    const form = $("#auth-form");
    for (const [key, value] of Object.entries(remembered)) {
      const input = form.elements.namedItem(key);
      if (input && key !== "totp") input.value = value;
    }
    if (withCode) form.elements.namedItem("totp").focus();
  }

  // ------------------------------------------------------------ the map
  let map = null;
  let tiles = null;
  let layers = [];
  let lastFitId = null;
  const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");

  function initMap() {
    if (map) return;
    map = L.map("map", { zoomControl: true, worldCopyJump: true }).setView([51.5074, -0.1278], 11);
    setTiles();
    darkQuery.addEventListener("change", () => { setTiles(); renderMap(); });
  }

  function setTiles() {
    if (tiles) tiles.remove();
    const style = darkQuery.matches ? "dark_all" : "light_all";
    tiles = L.tileLayer(`https://{s}.basemaps.cartocdn.com/${style}/{z}/{x}/{y}{r}.png`, {
      subdomains: "abcd", maxZoom: 19,
      attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors &copy; <a href="https://carto.com/attributions">CARTO</a>',
    }).addTo(map);
  }

  function clearLayers() {
    layers.forEach((layer) => layer.remove());
    layers = [];
  }

  function textTooltip(text) {
    return h("span", { text });
  }

  function renderMap() {
    if (!map) return;
    clearLayers();
    const empty = $("#map-empty");
    const device = selected();
    if (!device) {
      empty.hidden = false;
      empty.replaceChildren(emptyStateCard());
      return;
    }
    empty.hidden = true;
    const lost = device.mode === "lost";
    const color = lost ? cssVar("--orange") : cssVar("--steel");
    const points = state.detail.path.map((p) => [p.lat, p.lon]);
    if (points.length > 1) {
      layers.push(L.polyline(points, { color, weight: 3, opacity: 0.8 }).addTo(map));
      for (const p of state.detail.path.slice(0, -1)) {
        layers.push(L.circleMarker([p.lat, p.lon], { radius: 3, color, weight: 1, fillColor: color, fillOpacity: 0.9 })
          .bindTooltip(textTooltip(`${clock(p.ts)}${p.accuracy ? `, within ${Math.round(p.accuracy)} m` : ""}`))
          .addTo(map));
      }
    }
    if (device.location) {
      const here = [device.location.lat, device.location.lon];
      const stale = !device.online;
      if (device.location.accuracy) {
        layers.push(L.circle(here, { radius: device.location.accuracy, color, weight: 1, fillColor: color, fillOpacity: 0.12, interactive: false }).addTo(map));
      }
      const icon = L.divIcon({
        className: "beacon-icon",
        html: `<div class="beacon${lost ? " lost" : ""}${stale ? " stale" : ""}"><span class="beacon-dot"></span></div>`,
        iconSize: [22, 22], iconAnchor: [11, 11],
      });
      layers.push(L.marker(here, { icon, keyboard: false, title: device.name, zIndexOffset: 1000 })
        .bindTooltip(textTooltip(`${device.name}: ${ago(device.location.ts)}`), { direction: "top", offset: [0, -12] })
        .addTo(map));
      map.invalidateSize();
      if (lastFitId !== device.id) {
        lastFitId = device.id;
        if (points.length > 1) map.fitBounds(L.latLngBounds(points.concat([here])), { padding: [48, 48], maxZoom: 17 });
        else map.setView(here, 16);
      } else if (lost && !map.getBounds().pad(-0.25).contains(here)) {
        map.panTo(here);  // in Lost Mode the map follows the phone
      }
    }
  }

  function showOnMap(lat, lon, label) {
    if (!map) return;
    map.setView([lat, lon], 17);
    const marker = L.circleMarker([lat, lon], { radius: 9, color: cssVar("--orange"), weight: 3, fillOpacity: 0.15 })
      .bindTooltip(textTooltip(label), { permanent: true, direction: "top", offset: [0, -10] })
      .addTo(map);
    setTimeout(() => marker.remove(), 15000);
    if (window.matchMedia("(max-width: 860px)").matches) $("#map").scrollIntoView({ behavior: "smooth" });
  }

  function emptyStateCard() {
    return h("div", { class: "map-empty-card" },
      h("h2", { text: "No phone paired yet" }),
      h("p", { class: "muted", text: "Pair your Android phone once and its location shows up here." }),
      h("ol", { class: "steps" },
        h("li", { text: "Install the PhoneHome app on the phone (see the README)." }),
        h("li", { text: "Open it and enter this server's address." }),
        h("li", { text: "Enter the 6-digit pairing code from this dashboard." })),
      h("button", { class: "btn primary", type: "button", onclick: openPair, text: "Pair a phone" }));
  }

  // ------------------------------------------------------------ the panel
  function renderPanel() {
    const panel = $("#panel");
    const focusedKey = document.activeElement && panel.contains(document.activeElement) ? document.activeElement.dataset.key : null;
    panel.replaceChildren();
    const device = selected();
    if (!device) {
      panel.append(h("section", {},
        h("h1", { class: "device-name", text: "Welcome" }),
        h("p", { class: "muted", text: "Pair a phone to see its location, ring it, lock it, or switch on Lost Mode if it goes missing." }),
        h("button", { class: "btn primary", type: "button", onclick: openPair, text: "Pair a phone" })));
      return;
    }
    panel.append(readoutSection(device), actionsSection(device), lostSection(device), signalsSection(device),
      activitySection(), postureSection(), aboutSection(device));
    if (focusedKey) {
      const again = panel.querySelector(`[data-key="${focusedKey}"]`);
      if (again) again.focus();
    }
  }

  function readoutSection(device) {
    const lost = device.mode === "lost";
    const presence = lost ? (device.online ? "Lost Mode, reporting live" : "Lost Mode, out of contact")
      : (device.online ? "Online" : "Offline");
    const section = h("section", {},
      h("h1", { class: "device-name", text: device.name }),
      h("p", { class: `presence${device.online ? " online" : ""}${lost ? " lost" : ""}` },
        h("span", {}, `${presence}, last contact `, timeEl(device.last_seen))));

    if (device.location) {
      section.append(
        h("p", { class: "coords", "aria-label": `Latitude ${fmtLat(device.location.lat)}, longitude ${fmtLon(device.location.lon)}` },
          h("span", { text: fmtLat(device.location.lat) }), h("span", { text: fmtLon(device.location.lon) })),
        h("p", { class: "fix" },
          device.location.accuracy ? `Within ${Math.round(device.location.accuracy)} m, fixed ` : "Fixed ",
          timeEl(device.location.ts)));
    } else {
      section.append(h("p", { class: "coords none", text: "No location yet" }),
        h("p", { class: "fix", text: "The phone sends its first location shortly after pairing." }));
    }

    const battery = device.battery || {};
    const network = device.network || {};
    const sim = device.sim || {};
    const screen = device.screen || {};
    const level = typeof battery.level === "number" ? Math.round(battery.level) : null;
    const networkName = { wifi: "Wi-Fi", cellular: "Mobile data", ethernet: "Ethernet", vpn: "VPN", none: "No connection" }[network.type] || "Unknown";
    const simName = sim.state === "absent" ? "No SIM" : (sim.operator_name || sim.operator || "Unknown");
    const screenName = screen.interactive === undefined ? "Unknown" : (!screen.interactive ? "Off" : (screen.locked ? "Locked" : "Unlocked"));
    const meter = h("span", { class: "meter" });
    if (level !== null) {
      const fill = h("span", { class: `meter-fill${level <= 15 ? " low" : ""}` });
      fill.style.width = `${Math.min(100, Math.max(0, level))}%`;
      meter.append(fill);
    }
    section.append(h("dl", { class: "vitals" },
      h("div", {}, h("dt", { text: "Battery" }), h("dd", {}, level === null ? "Unknown" : `${level}%${battery.charging ? ", charging" : ""}`, level === null ? null : meter)),
      h("div", {}, h("dt", { text: "Network" }), h("dd", { text: networkName })),
      h("div", {}, h("dt", { text: "SIM" }), h("dd", { text: simName })),
      h("div", {}, h("dt", { text: "Screen" }), h("dd", { text: screenName }))));
    return section;
  }

  const COMMAND_LABELS = { locate: "Locate", ring: "Ring", stop_ring: "Stop ringing", lock: "Lock screen", message: "Message" };
  const COMMAND_STATES = { pending: "waiting for the phone", delivered: "sent to the phone", done: "done", failed: "failed", expired: "expired" };

  function actionsSection(device) {
    const ringing = state.detail.commands.some((c) => c.type === "ring" && c.status !== "failed" && c.status !== "expired" &&
      Date.now() / 1000 - c.created_at < (c.params.seconds || 30) + 30);
    const grid = h("div", { class: "actions-grid" },
      h("button", { class: "btn", type: "button", dataset: { key: "locate" }, onclick: () => sendCommand("locate"), text: "Locate now" }),
      ringing
        ? h("button", { class: "btn", type: "button", dataset: { key: "ring" }, onclick: () => sendCommand("stop_ring"), text: "Stop ringing" })
        : h("button", { class: "btn", type: "button", dataset: { key: "ring" }, onclick: () => sendCommand("ring", { seconds: 30 }), text: "Ring for 30 s" }),
      h("button", { class: "btn", type: "button", dataset: { key: "lock" }, onclick: () => sendCommand("lock"), text: "Lock screen" }),
      h("button", { class: "btn", type: "button", dataset: { key: "message" }, onclick: openMessage, text: "Show a message" }));
    const log = h("ul", { class: "command-log", "aria-label": "Recent actions" });
    for (const c of state.detail.commands.slice(0, 3)) {
      const label = `${COMMAND_LABELS[c.type] || c.type}: ${COMMAND_STATES[c.status] || c.status}`;
      log.append(h("li", { class: c.status === "failed" ? "failed" : "" },
        label, c.detail ? ` (${c.detail}) ` : " ", timeEl(c.completed_at || c.delivered_at || c.created_at)));
    }
    return h("section", {}, h("h2", { text: "Remote actions" }), grid,
      device.online ? null : h("p", { class: "hint", text: "The phone is offline. Actions wait on the server until it reconnects." }),
      log);
  }

  function lostSection(device) {
    if (device.mode === "lost") {
      return h("section", { class: "lost-control" },
        h("h2", { text: "Lost Mode is on" }),
        h("p", {}, `Since ${clock(device.lost.since)}. The phone shows: “${device.lost.message || ""}”`,
          device.lost.contact ? ` Contact: ${device.lost.contact}.` : ""),
        h("button", { class: "btn", type: "button", dataset: { key: "lost" }, onclick: turnOffLostMode, text: "Turn off Lost Mode" }));
    }
    return h("section", { class: "lost-control" },
      h("h2", { text: "Lost Mode" }),
      h("p", { text: "Locks the phone, reports its location every 30 seconds, locks it again if someone opens your banking apps, and alerts you if it's switched off." }),
      h("button", { class: "btn alarm", type: "button", dataset: { key: "lost" }, onclick: openLostMode, text: "Turn on Lost Mode" }));
  }

  function alertItem(alert, showDevice) {
    const meta = h("div", { class: "meta" }, timeEl(alert.ts));
    if (showDevice && alert.device_id) meta.prepend(h("span", { class: "device-tag", text: deviceName(alert.device_id) }));
    if (alert.lat !== null && alert.lon !== null && alert.lat !== undefined) {
      meta.append(h("button", {
        class: "linklike", type: "button", text: "Show on map",
        onclick: () => {
          if (alert.device_id && alert.device_id !== state.selectedId) selectDevice(alert.device_id);
          $("#sheet").close();
          showOnMap(alert.lat, alert.lon, alert.title);
        },
      }));
    }
    const photo = alert.photo_id
      ? h("button", { class: "photo-thumb", type: "button", "aria-label": "Open the photo", onclick: () => openPhoto(alert) },
        h("img", { src: `/api/photos/${encodeURIComponent(alert.photo_id)}`, alt: "", loading: "lazy" }))
      : null;
    return h("li", { class: alert.acknowledged ? "" : "unread" },
      h("span", { class: `sev ${alert.severity}`, "aria-hidden": "true" }),
      h("div", {},
        h("span", { class: "visually-hidden", text: `${alert.severity} alert: ` }),
        h("h3", { text: alert.title }),
        alert.body ? h("p", { text: alert.body }) : null,
        photo,
        meta));
  }

  function openPhoto(alert) {
    openModal("Photo from the phone", (body, close) => {
      body.append(
        h("img", { class: "photo-full", src: `/api/photos/${encodeURIComponent(alert.photo_id)}`, alt: `Front camera photo: ${alert.title}` }),
        h("p", { class: "hint", text: `Taken by the front camera when the owner check failed, ${new Date(alert.ts * 1000).toLocaleString()}.` }),
        h("div", { class: "form-actions" }, h("button", { class: "btn primary", type: "button", onclick: close, text: "Close" })));
    });
  }

  function activitySection() {
    const list = h("ul", { class: "activity" });
    if (!state.deviceAlerts.length) {
      return h("section", {}, h("h2", { text: "Activity" }),
        h("p", { class: "hint", text: "Nothing yet. Power, SIM, wrong-PIN and Lost Mode alerts for this phone appear here." }));
    }
    state.deviceAlerts.slice(0, 15).forEach((a) => list.append(alertItem(a, false)));
    return h("section", {}, h("h2", { text: "Activity" }), list);
  }

  function postureSection() {
    const posture = state.detail.posture;
    const list = h("ul", { class: "checks" });
    for (const check of posture.checks) {
      list.append(h("li", { class: check.state },
        svg(ICONS[check.state] || ICONS.unknown, "icon"),
        h("span", {}, h("span", { class: "visually-hidden", text: `${check.state}: ` }), check.label,
          h("span", { class: "help", text: check.help }))));
    }
    return h("section", {}, h("h2", { text: "Security check" }),
      h("p", { class: "posture-score", text: `${posture.passed} of ${posture.total} checks passed` }), list);
  }

  const KEY_LEVELS = { strongbox: "StrongBox security chip", tee: "Trusted execution environment", software: "Software only" };

  function aboutSection(device) {
    return h("section", {}, h("h2", { text: "This phone" }),
      h("dl", { class: "facts" },
        h("dt", { text: "Model" }), h("dd", { text: device.model || "Unknown" }),
        h("dt", { text: "System" }), h("dd", { text: device.os_version || "Unknown" }),
        h("dt", { text: "App" }), h("dd", { text: device.app_version ? `PhoneHome ${device.app_version}` : "Unknown" }),
        h("dt", { text: "Signing key" }), h("dd", { text: KEY_LEVELS[device.key_level] || device.key_level || "Unknown" }),
        h("dt", { text: "Paired" }), h("dd", { text: clock(device.paired_at) }),
        h("dt", { text: "Device ID" }), h("dd", { text: device.id })),
      h("div", { class: "row-actions" },
        h("button", { class: "btn quiet", type: "button", dataset: { key: "rename" }, onclick: openRename, text: "Rename" }),
        h("button", { class: "btn danger", type: "button", dataset: { key: "remove" }, onclick: removeDevice, text: "Remove phone" })));
  }

  function renderLostBand() {
    const device = selected();
    const band = $("#lostband");
    const show = Boolean(device && device.mode === "lost");
    const changed = band.hidden === show;
    band.hidden = !show;
    if (show) {
      const onFor = device.lost.since ? Date.now() / 1000 - device.lost.since : 0;
      const since = !device.lost.since ? "" : (onFor < 60 ? "Turned on just now. " : `On for ${duration(onFor)}. `);
      $("#lostband-detail").textContent = `${since}Tracking ${device.name} every 30 seconds. Last report ${ago(device.last_seen)}.`;
    }
    if (changed && map) setTimeout(() => map.invalidateSize(), 0);
  }

  function renderPicker() {
    const picker = $("#picker");
    const select = $("#device-select");
    picker.hidden = state.devices.length < 2;
    select.replaceChildren(...state.devices.map((d) => h("option", { value: d.id, text: d.mode === "lost" ? `${d.name} (lost)` : d.name })));
    if (state.selectedId) select.value = state.selectedId;
  }

  function renderAlertCount() {
    const count = $("#alert-count");
    count.hidden = !state.unread;
    count.textContent = String(state.unread);
  }

  function setLive(on) {
    const live = $("#live");
    live.classList.toggle("on", on);
    live.textContent = on ? "Live" : "Reconnecting";
  }

  // ------------------------------------------------------------ data flow
  async function refreshDevices() {
    const result = await api("/api/devices");
    state.devices = result.devices;
    if (!state.devices.some((d) => d.id === state.selectedId)) {
      state.selectedId = state.devices.length ? state.devices[0].id : null;
    }
    renderPicker();
  }

  async function refreshDetail() {
    if (!state.selectedId) {
      state.detail = null;
      state.deviceAlerts = [];
    } else {
      const id = encodeURIComponent(state.selectedId);
      const [detail, alerts, signals] = await Promise.all([
        api(`/api/devices/${id}`), api(`/api/alerts?limit=40&device_id=${id}`), api("/api/signals").catch(() => null)]);
      state.detail = detail;
      state.deviceAlerts = alerts.alerts;
      state.unread = alerts.unread;
      if (signals) state.signals = signals;
    }
    renderPanel();
    renderLostBand();  // before the map, so the map is measured at its final size
    renderMap();
    renderAlertCount();
  }

  async function refreshAll() {
    try {
      await refreshDevices();
      const unread = await api("/api/alerts?limit=1");
      state.unread = unread.unread;
      await refreshDetail();
    } catch (e) {
      if (e.status === 401) showLogin();
      else toast("Couldn't load the dashboard", e.message, "warning");
    }
  }

  const scheduleDetail = debounce(() => refreshDetail().catch(() => {}), 250);
  const scheduleDevices = debounce(() => refreshDevices().catch(() => {}), 800);

  function selectDevice(id) {
    state.selectedId = id;
    lastFitId = null;
    renderPicker();
    refreshDetail().catch((e) => toast("Couldn't load that phone", e.message, "warning"));
  }

  // Live updates over Server-Sent Events.
  let stream = null;
  let streamErrors = 0;

  function connectStream() {
    if (stream) stream.close();
    stream = new EventSource("/api/stream");
    stream.onopen = () => { streamErrors = 0; setLive(true); };
    stream.onmessage = (event) => {
      let message;
      try { message = JSON.parse(event.data); } catch (_) { return; }
      onMessage(message);
    };
    stream.onerror = async () => {
      setLive(false);
      streamErrors += 1;
      if (streamErrors >= 3) {
        streamErrors = 0;
        try { await api("/api/me"); } catch (e) {
          if (e.status === 401) { stream.close(); showLogin(); }
        }
      }
    };
  }

  function onMessage(message) {
    if (message.type === "alert") {
      const alert = message.alert;
      state.unread += 1;
      renderAlertCount();
      if (alert.kind === "paired") onPaired(alert);
      else if (alert.severity !== "info") toast(alert.device_id ? `${deviceName(alert.device_id)}: ${alert.title}` : alert.title, alert.body, alert.severity);
      desktopNotify(alert);
      if (!alert.device_id || alert.device_id === state.selectedId) scheduleDetail();
      scheduleDevices();
    } else if (message.type === "device" || message.type === "command" || message.type === "photo") {
      if (message.device_id === state.selectedId) scheduleDetail();
      scheduleDevices();
    } else if (message.type === "signals") {
      scheduleSignals();
    }
  }

  function desktopNotify(alert) {
    if (!("Notification" in window) || Notification.permission !== "granted" || !document.hidden) return;
    if (alert.severity === "info") return;
    try {
      new Notification(`PhoneHome: ${alert.title}`, { body: alert.body || "", tag: `phonehome-${alert.id}` });
    } catch (_) { /* some browsers only allow notifications from a service worker */ }
  }

  // ------------------------------------------------------------ actions
  async function sendCommand(type, params = {}) {
    const device = selected();
    if (!device) return;
    try {
      await api(`/api/devices/${encodeURIComponent(device.id)}/commands`, { method: "POST", body: { type, params } });
      toast(`${COMMAND_LABELS[type]} sent`, device.online ? "The phone should respond within a few seconds." : "The phone is offline. It gets this as soon as it reconnects.");
      scheduleDetail();
    } catch (e) {
      toast(`Couldn't send ${COMMAND_LABELS[type].toLowerCase()}`, e.message, "warning");
    }
  }

  function openModal(title, build) {
    const modal = $("#modal");
    $("#modal-title").textContent = title;
    const body = $("#modal-body");
    body.replaceChildren();
    build(body, () => modal.close());
    if (!modal.open) modal.showModal();
    const first = body.querySelector("input, textarea, button");
    if (first) first.focus();
    return modal;
  }

  function formModal(title, intro, fields, submitLabel, submitClass, onSubmit) {
    openModal(title, (body, close) => {
      const form = h("form", { novalidate: true });
      if (intro) form.append(h("p", { class: "muted", text: intro }));
      for (const f of fields) {
        if (f.type === "checkbox") {
          form.append(h("label", { class: "check-row" }, h("input", { type: "checkbox", name: f.name, checked: Boolean(f.value) }), h("span", { text: f.label })));
        } else if (f.type === "textarea") {
          const area = h("textarea", { name: f.name, maxlength: f.maxlength || 300, rows: 3 });
          area.value = f.value || "";
          form.append(h("label", { class: "field" }, h("span", { text: f.label }), area, f.hint ? h("span", { class: "hint", text: f.hint }) : null));
        } else {
          const input = h("input", { name: f.name, type: f.type || "text", maxlength: f.maxlength, autocomplete: f.autocomplete || "off", inputmode: f.inputmode });
          input.value = f.value || "";
          form.append(h("label", { class: "field" }, h("span", { text: f.label }), input, f.hint ? h("span", { class: "hint", text: f.hint }) : null));
        }
      }
      const error = h("p", { class: "form-error", role: "alert" });
      const submit = h("button", { class: `btn ${submitClass}`, type: "submit", text: submitLabel });
      form.append(error, h("div", { class: "form-actions" },
        h("button", { class: "btn quiet", type: "button", onclick: close, text: "Cancel" }), submit));
      form.onsubmit = async (event) => {
        event.preventDefault();
        const values = {};
        for (const f of fields) {
          const input = form.elements.namedItem(f.name);
          values[f.name] = f.type === "checkbox" ? input.checked : input.value;
        }
        submit.disabled = true;
        error.textContent = "";
        try { await onSubmit(values); close(); } catch (e) { error.textContent = e.message; } finally { submit.disabled = false; }
      };
      body.append(form);
    });
  }

  function confirmModal(title, text, confirmLabel, confirmClass, onConfirm) {
    formModal(title, text, [], confirmLabel, confirmClass, onConfirm);
  }

  function openMessage() {
    const device = selected();
    formModal("Show a message", `Shows a full-screen message on ${device.name}, even on the lock screen.`, [
      { name: "text", label: "Message", type: "textarea", value: "If you found this phone, please call me.", maxlength: 300 },
      { name: "contact", label: "Phone number to show (optional)", type: "tel", maxlength: 80, value: device.lost.contact || "" },
    ], "Show message", "primary", async (values) => {
      await api(`/api/devices/${encodeURIComponent(device.id)}/commands`, { method: "POST", body: { type: "message", params: values } });
      toast("Message sent", "It appears on the phone within a few seconds.");
      scheduleDetail();
    });
  }

  async function openLostMode() {
    const device = selected();
    if (!state.settings) {
      try { state.settings = await api("/api/settings"); } catch (_) { state.settings = {}; }
    }
    formModal("Turn on Lost Mode", "The phone locks now, reports every 30 seconds, and locks itself again if someone opens Settings or a protected app.", [
      { name: "message", label: "Message on the lock screen", type: "textarea", value: state.settings.default_lost_message || "This phone has been reported lost. Please contact the owner.", maxlength: 300 },
      { name: "contact", label: "Phone number to show", type: "tel", maxlength: 80, value: state.settings.default_lost_contact || "", hint: "A number a finder can call, such as a friend's phone." },
      { name: "siren", label: "Sound the alarm too (plays at full volume, even on silent)", type: "checkbox", value: false },
    ], "Turn on Lost Mode", "alarm", async (values) => {
      await api(`/api/devices/${encodeURIComponent(device.id)}/lost-mode`, { method: "POST", body: { enabled: true, ...values } });
      scheduleDetail();
    });
  }

  function turnOffLostMode() {
    const device = selected();
    confirmModal("Turn off Lost Mode?", `${device.name} goes back to normal protection and reports every 15 minutes.`,
      "Turn off Lost Mode", "primary", async () => {
        await api(`/api/devices/${encodeURIComponent(device.id)}/lost-mode`, { method: "POST", body: { enabled: false } });
        toast("Lost Mode turned off", "");
        scheduleDetail();
      });
  }

  function openRename() {
    const device = selected();
    formModal("Rename phone", null, [{ name: "name", label: "Name", value: device.name, maxlength: 60 }], "Save name", "primary", async (values) => {
      await api(`/api/devices/${encodeURIComponent(device.id)}`, { method: "PATCH", body: values });
      await refreshDevices();
      scheduleDetail();
    });
  }

  function removeDevice() {
    const device = selected();
    confirmModal(`Remove ${device.name}?`, "Its key stops working straight away and it stops reporting. Its history stays on the server. To use it again, pair it again.",
      "Remove phone", "danger", async () => {
        await api(`/api/devices/${encodeURIComponent(device.id)}`, { method: "DELETE" });
        toast(`${device.name} removed`, "");
        state.selectedId = null;
        await refreshAll();
      });
  }

  // Pairing
  function formatCode(code) {
    return `${code.slice(0, 3)} ${code.slice(3)}`;
  }

  async function openPair() {
    let result;
    try { result = await api("/api/pairing-codes", { method: "POST" }); } catch (e) {
      toast("Couldn't create a pairing code", e.message, "warning");
      return;
    }
    state.pairing = result;
    const isLocal = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
    openModal("Pair a phone", (body, close) => {
      const countdown = h("p", { class: "muted small" });
      const steps = h("ol", { class: "steps" },
        h("li", { text: "Install and open the PhoneHome app on the Android phone." }),
        h("li", {}, "Enter the server address: ", h("strong", { text: isLocal ? "your laptop's network address" : location.origin })),
        h("li", { text: "Enter this code and tap Pair." }));
      body.append(steps, h("p", { class: "pair-code", text: formatCode(result.code), "aria-label": `Pairing code ${result.code.split("").join(" ")}` }), countdown);
      if (isLocal) {
        body.append(h("p", { class: "hint", text: "Your phone can't use “localhost”. Start the server with --lan and use the address it prints (for example http://192.168.1.20:8000), or your tunnel's https address." }));
      }
      body.append(h("p", { class: "hint" }, "The app then shows the server key. It should match: ", h("span", { class: "fingerprint", text: result.server_fingerprint })),
        h("div", { class: "form-actions" }, h("button", { class: "btn primary", type: "button", onclick: close, text: "Done" })));
      const tick = () => {
        const left = Math.max(0, result.expires_at - Math.floor(Date.now() / 1000));
        if (!$("#modal").open || state.pairing !== result) { clearInterval(timer); return; }
        countdown.textContent = left > 0 ? `Expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}` : "This code has expired. Close and create a new one.";
        if (left <= 0) clearInterval(timer);
      };
      const timer = setInterval(tick, 1000);
      tick();
    });
  }

  async function onPaired(alert) {
    if ($("#modal").open && state.pairing) $("#modal").close();
    state.pairing = null;
    toast("Phone paired", alert.body);
    await refreshDevices();
    if (alert.device_id) selectDevice(alert.device_id);
  }

  // Sheets: alerts and settings
  function openSheet(title, build) {
    const sheet = $("#sheet");
    state.sheetView = title;
    $("#sheet-title").textContent = title;
    const body = $("#sheet-body");
    body.replaceChildren();
    build(body);
    if (!sheet.open) sheet.showModal();
  }

  async function openAlerts() {
    let result;
    try { result = await api("/api/alerts?limit=150"); } catch (e) { toast("Couldn't load alerts", e.message, "warning"); return; }
    openSheet("Alerts", (body) => {
      const markAll = h("button", {
        class: "btn quiet", type: "button", text: "Mark all as read",
        onclick: async () => {
          await api("/api/alerts/ack-all", { method: "POST" });
          state.unread = 0;
          renderAlertCount();
          body.querySelectorAll(".unread").forEach((el) => el.classList.remove("unread"));
          scheduleDetail();
        },
      });
      body.append(h("div", { class: "sheet-tools" }, markAll));
      if (!result.alerts.length) {
        body.append(h("p", { class: "hint", text: "No alerts yet. You'll see wrong PINs, power-offs, SIM changes and Lost Mode events here." }));
        return;
      }
      const list = h("ul", { class: "activity" });
      result.alerts.forEach((a) => list.append(alertItem(a, true)));
      body.append(list);
    });
  }

  async function openSettings() {
    let cfg;
    let audit;
    try {
      [cfg, audit] = await Promise.all([api("/api/settings"), api("/api/audit?limit=60")]);
    } catch (e) { toast("Couldn't load settings", e.message, "warning"); return; }
    state.settings = cfg;
    openSheet("Settings", (body) => {
      const form = h("form", { novalidate: true });
      const field = (name, label, hint, attrs = {}) => {
        const input = h(attrs.textarea ? "textarea" : "input", { name, type: attrs.type || "text", maxlength: attrs.maxlength, min: attrs.min, max: attrs.max, inputmode: attrs.inputmode, autocomplete: "off", placeholder: attrs.placeholder });
        input.value = attrs.value !== undefined ? attrs.value : (cfg[name] ?? "");
        return h("label", { class: "field" }, h("span", { text: label }), input, hint ? h("span", { class: "hint", text: hint }) : null);
      };
      const result = h("p", { class: "form-error", role: "status" });
      form.append(
        h("section", {},
          h("h3", { text: "Alerts on your phone" }),
          h("p", { class: "hint", text: "Install the free ntfy app on your iPhone, subscribe to a long random topic name, then paste its address here. Anyone who knows the topic name can read it, so make it hard to guess." }),
          field("ntfy_url", "ntfy topic address", null, { placeholder: `https://ntfy.sh/${randomTopic()}`, maxlength: 300 }),
          h("button", { class: "linklike small", type: "button", text: "Fill in a private random topic", onclick: () => {
            form.elements.namedItem("ntfy_url").value = `https://ntfy.sh/${randomTopic()}`;
          } }),
          field("ntfy_token", "ntfy access token (optional)", cfg.ntfy_token_set ? "A token is saved. Leave blank to keep it." : "Only needed for a protected ntfy server.", { type: "password", value: "", maxlength: 200 }),
          field("webhook_url", "Webhook address (optional)", "Discord, Slack or any service that accepts a JSON POST.", { maxlength: 500 })),
        h("section", {},
          h("h3", { text: "Lost Mode" }),
          field("default_lost_message", "Default lock-screen message", null, { textarea: true, maxlength: 300 }),
          field("default_lost_contact", "Default contact number", null, { type: "tel", maxlength: 80 }),
          field("auto_lost_failed_unlocks", "Switch on Lost Mode after this many wrong PINs", "0 means never. 5 is a sensible choice.", { type: "number", min: 0, max: 50, inputmode: "numeric" }),
          h("label", { class: "check-row" },
            h("input", { type: "checkbox", name: "auto_lost_on_guard_fail", checked: cfg.auto_lost_on_guard_fail !== "0" }),
            h("span", { text: "Switch on Lost Mode when someone fails the Bank Guard check (fingerprint or face, then your owner pattern)" }))),
        h("section", {},
          h("h3", { text: "History and offline alerts" }),
          field("offline_minutes", "Alert me when a phone is silent for (minutes)", "In Lost Mode the alert comes after 3 minutes at most.", { type: "number", min: 1, max: 1440, inputmode: "numeric" }),
          field("retention_days", "Keep location history for (days)", "Older locations are deleted automatically.", { type: "number", min: 1, max: 3650, inputmode: "numeric" })),
        result,
        h("div", { class: "form-actions" },
          h("button", { class: "btn quiet", type: "button", text: "Send a test alert", onclick: async () => {
            result.textContent = "Sending…";
            try {
              const r = await api("/api/settings/test-alert", { method: "POST" });
              result.textContent = r.ok ? "Test alert sent. Check your phone." : r.errors.join(" ");
            } catch (e) { result.textContent = e.message; }
          } }),
          h("button", { class: "btn primary", type: "submit", text: "Save settings" })));
      form.onsubmit = async (event) => {
        event.preventDefault();
        const v = (name) => form.elements.namedItem(name).value;
        const payload = {
          ntfy_url: v("ntfy_url").trim(), webhook_url: v("webhook_url").trim(),
          ntfy_token: v("ntfy_token") ? v("ntfy_token") : null,
          default_lost_message: v("default_lost_message"), default_lost_contact: v("default_lost_contact"),
          auto_lost_failed_unlocks: Number(v("auto_lost_failed_unlocks") || 0),
          auto_lost_on_guard_fail: form.elements.namedItem("auto_lost_on_guard_fail").checked ? 1 : 0,
          offline_minutes: Number(v("offline_minutes") || 5), retention_days: Number(v("retention_days") || 30),
        };
        try {
          state.settings = await api("/api/settings", { method: "PUT", body: payload });
          result.textContent = "Settings saved.";
          form.elements.namedItem("ntfy_token").value = "";
        } catch (e) { result.textContent = e.message; }
      };
      body.append(form, twoFactorSection(), notificationsSection(), auditSection(audit.entries), serverSection(),
        h("section", {}, h("h3", { text: "Account" }),
          h("p", { class: "hint", text: `Signed in as ${state.me.username}.` }),
          h("button", { class: "btn quiet", type: "button", text: "Log out", onclick: () => { $("#sheet").close(); logout(); } })));
    });
  }

  function randomTopic() {
    // 32-letter alphabet, so each random byte maps without bias; about 70 bits of randomness.
    const alphabet = "abcdefghijkmnpqrstuvwxyz23456789";
    const bytes = new Uint8Array(14);
    crypto.getRandomValues(bytes);
    return `phonehome-${Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("")}`;
  }

  function twoFactorSection() {
    const section = h("section", {}, h("h3", { text: "Two-factor sign-in" }));
    const render = () => {
      section.replaceChildren(h("h3", { text: "Two-factor sign-in" }));
      if (state.me.totp_enabled) {
        section.append(h("p", { class: "hint", text: "On. Signing in needs your password and a code from your authenticator app." }),
          h("button", { class: "btn quiet", type: "button", text: "Turn off two-factor", onclick: () => {
            formModal("Turn off two-factor", "Confirm with your password and a current code.", [
              { name: "password", label: "Password", type: "password", autocomplete: "current-password" },
              { name: "code", label: "Authenticator code", inputmode: "numeric", maxlength: 6, autocomplete: "one-time-code" },
            ], "Turn off two-factor", "danger", async (values) => {
              await api("/api/totp/disable", { method: "POST", body: values });
              state.me.totp_enabled = false;
              render();
            });
          } }));
        return;
      }
      section.append(h("p", { class: "hint", text: "Off. Anyone with your password can control your phone. Turn this on with an app such as Microsoft Authenticator, Google Authenticator or 1Password." }),
        h("button", { class: "btn primary", type: "button", text: "Turn on two-factor", onclick: async () => {
          let setup;
          try { setup = await api("/api/totp/setup", { method: "POST" }); } catch (e) { toast("Couldn't start", e.message, "warning"); return; }
          section.replaceChildren(h("h3", { text: "Two-factor sign-in" }),
            h("p", { class: "hint", text: "Scan this code with your authenticator app, or type the key in by hand." }),
            h("img", { class: "qr", src: setup.qr, alt: "QR code for your authenticator app" }),
            h("p", { class: "secret", text: setup.secret.replace(/(.{4})/g, "$1 ").trim() }));
          const error = h("p", { class: "form-error", role: "alert" });
          const input = h("input", { name: "code", inputmode: "numeric", maxlength: 6, autocomplete: "one-time-code" });
          const form = h("form", {}, h("label", { class: "field" }, h("span", { text: "Code from the app" }), input), error,
            h("div", { class: "form-actions" }, h("button", { class: "btn primary", type: "submit", text: "Confirm and turn on" })));
          form.onsubmit = async (event) => {
            event.preventDefault();
            try {
              await api("/api/totp/enable", { method: "POST", body: { code: input.value } });
              state.me.totp_enabled = true;
              toast("Two-factor is on", "You'll need a code next time you sign in.");
              render();
            } catch (e) { error.textContent = e.message; }
          };
          section.append(form);
          input.focus();
        } }));
    };
    render();
    return section;
  }

  function notificationsSection() {
    const section = h("section", {}, h("h3", { text: "Alerts on this laptop" }));
    if (!("Notification" in window)) {
      section.append(h("p", { class: "hint", text: "This browser can't show desktop notifications." }));
      return section;
    }
    const status = h("p", { class: "hint" });
    const update = () => {
      status.textContent = Notification.permission === "granted"
        ? "On. Warnings and critical alerts pop up when this tab is in the background."
        : Notification.permission === "denied" ? "Blocked in your browser's site settings." : "Off.";
    };
    update();
    section.append(status);
    if (Notification.permission === "default") {
      section.append(h("button", { class: "btn quiet", type: "button", text: "Allow desktop notifications", onclick: async () => {
        await Notification.requestPermission();
        update();
      } }));
    }
    return section;
  }

  const AUDIT_LABELS = {
    login: "Signed in", login_failed: "Failed sign-in", login_blocked: "Sign-in blocked (too many attempts)",
    logout: "Signed out", setup: "Account created", setup_failed: "Wrong setup token", pairing_code_created: "Pairing code created",
    paired: "Phone paired", pair_failed: "Wrong pairing code", device_removed: "Phone removed", device_renamed: "Phone renamed",
    lost_mode_on: "Lost Mode on", lost_mode_off: "Lost Mode off", settings_changed: "Settings changed", test_alert: "Test alert",
    totp_enabled: "Two-factor turned on", totp_disabled: "Two-factor turned off", totp_disable_failed: "Failed attempt to turn off two-factor",
    photo_received: "Photo received from a phone",
    reported_stolen: "Phone reported stolen", trust_restored: "Trust restored (phone recovered)",
    signals_high: "Theft signals sent", signals_medium: "Warning signals sent", signals_restored: "All-clear signals sent",
    signal_service_linked: "Service linked for theft signals", signal_service_unlinked: "Service unlinked",
    signal_stream_status: "Signal stream paused or resumed", signal_test: "Test signal sent", adapter_saved: "Service adapter saved",
    ssf_stream_created: "A service subscribed to theft signals", ssf_stream_updated: "A service changed its subscription",
    ssf_stream_deleted: "A service unsubscribed", ssf_status_changed: "A service paused or resumed its stream",
    ssf_token_failed: "Wrong service credentials",
  };

  function auditSection(entries) {
    const list = h("ul", { class: "audit" });
    for (const e of entries) {
      const label = AUDIT_LABELS[e.action] || (e.action.startsWith("command:") ? `Sent: ${COMMAND_LABELS[e.action.slice(8)] || e.action.slice(8)}` : e.action);
      list.append(h("li", {},
        h("span", { class: "what", text: label }), timeEl(e.ts),
        h("span", { class: "who", text: `${e.actor}${e.ip ? ` from ${e.ip}` : ""}` }),
        e.detail ? h("span", { class: "detail", text: e.detail }) : null));
    }
    return h("section", {}, h("h3", { text: "Security log" }),
      h("p", { class: "hint", text: "Every sign-in and every action taken from this dashboard." }), list);
  }

  function serverSection() {
    return h("section", {}, h("h3", { text: "This server" }),
      h("dl", { class: "facts" },
        h("dt", { text: "Version" }), h("dd", { text: state.me.version }),
        h("dt", { text: "Server key" }), h("dd", { class: "fingerprint", text: state.me.server_fingerprint })),
      h("p", { class: "hint", text: "Your phone pins this key when it pairs and rejects any reply not signed with it." }));
  }

  // ------------------------------------------------------------ theft signals
  const fmtSeconds = (s) => (s < 1 ? `${Math.max(1, Math.round(s * 1000))} ms` : `${s.toFixed(1)} s`);
  const DONE = new Set(["delivered", "acked"]);
  const ADAPTER_LABELS = {
    base_url: "API address", access_token: "Personal access token", realm: "Realm", client_id: "Client ID",
    client_secret: "Client secret", username: "Username", tenant_id: "Directory (tenant) ID", user: "User (object ID or sign-in name)",
  };

  async function refreshSignals() {
    try { state.signals = await api("/api/signals"); } catch (_) { return; }
    if (state.detail) renderPanel();
    if ($("#sheet").open && state.sheetView === "Theft signals") updateSignalsSheet();
  }
  const scheduleSignals = debounce(() => refreshSignals(), 200);

  function linkedCount(sig) {
    return sig.services.filter((s) => s.stream && s.stream.status === "enabled").length +
      sig.adapters.filter((a) => a.enabled && a.ready).length;
  }

  function byTarget(incident) {
    const targets = new Map();
    for (const d of incident.deliveries) {
      const t = targets.get(d.target) || { target: d.target, kind: d.kind, total: 0, done: 0, failed: 0, seconds: null, detail: "" };
      t.total += 1;
      if (DONE.has(d.status)) t.done += 1;
      if (d.status === "failed") { t.failed += 1; t.detail = d.detail || t.detail; }
      if (d.kind === "adapter" && d.detail) t.detail = d.detail;
      if (d.seconds !== null && (t.seconds === null || d.seconds > t.seconds)) t.seconds = d.seconds;
      targets.set(d.target, t);
    }
    return [...targets.values()];
  }

  function deliveryList(incident, detailed) {
    const list = h("ul", { class: "deliveries" });
    const rows = detailed ? incident.deliveries.map((d) => ({
      state: DONE.has(d.status) ? "ok" : d.status === "failed" ? "fail" : d.status === "dropped" ? "warn" : "pending",
      label: `${d.target}: ${d.kind === "adapter" ? (d.detail || "Direct action") : d.event}`,
      time: d.seconds !== null ? fmtSeconds(d.seconds) : (d.status === "failed" ? "failed" : d.status),
      title: d.detail || "",
    })) : byTarget(incident).map((t) => ({
      state: t.failed ? "fail" : t.done === t.total ? "ok" : "pending",
      label: t.kind === "adapter" ? `${t.target}: ${t.detail || "direct action"}` : `${t.target}: ${t.total} signal${t.total === 1 ? "" : "s"}`,
      time: t.failed ? "not reached" : t.done === t.total && t.seconds !== null ? fmtSeconds(t.seconds) : "sending",
      title: t.detail,
    }));
    for (const row of rows) {
      list.append(h("li", { class: row.state, title: row.title || null },
        svg(ICONS[row.state === "ok" ? "pass" : row.state === "pending" ? "unknown" : row.state], "icon"),
        h("span", { text: row.label }), h("span", { class: "time", text: row.time })));
    }
    return list;
  }

  function signalsSection(device) {
    const sig = state.signals;
    if (!sig) return null;
    const open = sig.open[device.id];
    const incident = open ? sig.incidents.find((i) => i.id === open.incident_id) : null;
    if (open) {
      const stolen = open.level === "high";
      const contained = incident && incident.seconds_to_contain !== null && incident.deliveries.length;
      const text = stolen
        ? `Linked services were told to stop trusting ${device.name}${contained ? `, all within ${fmtSeconds(incident.seconds_to_contain)}` : ""}.`
        : "Linked services ask for extra checks until you say it's safe again.";
      return h("section", { class: `signal-control ${stolen ? "stolen" : "missing"}` },
        h("h2", { text: stolen ? "Reported stolen" : "Marked missing" }),
        h("p", { text: text }),
        incident && incident.deliveries.length ? deliveryList(incident, false) : null,
        h("div", { class: "row-actions" },
          stolen ? null : h("button", { class: "btn alarm", type: "button", dataset: { key: "stolen" }, onclick: reportStolen, text: "Report stolen" }),
          h("button", { class: "btn", type: "button", dataset: { key: "restore" }, onclick: restoreTrust, text: "I've got it back" })));
    }
    const linked = linkedCount(sig);
    return h("section", { class: "signal-control" },
      h("h2", { text: "Theft signals" }),
      h("p", { text: linked
        ? `If ${device.name} is stolen, ${linked} linked service${linked === 1 ? "" : "s"} stop trusting it within seconds. A failed Bank Guard check does this by itself.`
        : "Link your bank and other services, so a theft signs this phone out of them automatically." }),
      h("div", { class: "row-actions" },
        h("button", { class: "btn danger", type: "button", dataset: { key: "stolen" }, onclick: reportStolen, text: "Report stolen" }),
        h("button", { class: "btn quiet", type: "button", dataset: { key: "services" }, onclick: openSignals, text: linked ? "Linked services" : "Link a service" })));
  }

  function reportStolen() {
    const device = selected();
    confirmModal(`Report ${device.name} stolen?`,
      "Lost Mode switches on, and every linked service is told to sign the phone out, stop trusting text messages to it and freeze what it can. Frozen cards stay frozen until you unfreeze them.",
      "Report stolen", "alarm", async () => {
        await api(`/api/devices/${encodeURIComponent(device.id)}/report-stolen`, { method: "POST" });
        scheduleDetail();
      });
  }

  function restoreTrust() {
    const device = selected();
    confirmModal("Got it back?",
      "Linked services are told the risk is over, so signing in and text-message codes work again. Frozen cards stay frozen until you unfreeze them in your bank's app. Check the phone first: remove any fingerprint or face you don't recognise.",
      "Restore trust", "primary", async () => {
        await api(`/api/devices/${encodeURIComponent(device.id)}/restore-trust`, { method: "POST" });
        toast("Trust restored", "Linked services have been told you have the phone back.");
        scheduleDetail();
      });
  }

  async function openSignals() {
    try { state.signals = await api("/api/signals"); } catch (e) { toast("Couldn't load theft signals", e.message, "warning"); return; }
    openSheet("Theft signals", (body) => {
      const sig = state.signals;
      body.append(
        h("section", {},
          h("p", { text: "When a phone is stolen, the phone isn't the prize: your accounts are. PhoneHome tells every linked service to stop trusting the phone, in the open standard that Google, Microsoft and Okta use inside companies: OpenID Shared Signals, with CAEP events." }),
          h("dl", { class: "facts" },
            h("dt", { text: "Transmitter" }), h("dd", { class: "mono", text: sig.metadata_url }),
            h("dt", { text: "Token endpoint" }), h("dd", { class: "mono", text: sig.token_url })),
          sig.https ? null : h("p", { class: "hint warn", text: "Services outside this computer need an https address. Put PhoneHome behind your tunnel and set PHONEHOME_PUBLIC_URL to that address." })),
        h("section", {}, h("h3", { text: "Linked services" }), h("div", { id: "sig-services" })),
        h("section", {}, h("h3", { text: "Theft reports" }), h("div", { id: "sig-incidents" })),
        adaptersSection(sig),
        signalSettingsSection(sig));
      updateSignalsSheet();
    });
  }

  function updateSignalsSheet() {
    const sig = state.signals;
    const services = $("#sig-services");
    const incidents = $("#sig-incidents");
    if (!services || !incidents) return;
    services.replaceChildren(servicesList(sig));
    incidents.replaceChildren(incidentsList(sig));
  }

  function servicesList(sig) {
    const wrap = h("div", {});
    if (!sig.services.length) {
      wrap.append(h("p", { class: "hint", text: "None yet. Linking gives a service a client ID and secret, which it uses to subscribe to your signals." }));
    }
    const list = h("ul", { class: "services" });
    for (const s of sig.services) {
      const st = s.stream;
      const ok = Boolean(st && st.status === "enabled" && st.verified_at);
      const status = !st ? "Not connected yet. Give it the client ID and secret."
        : st.status !== "enabled" ? `Stream ${st.status}.`
        : st.verified_at ? `Connected by ${st.method}, verified ${ago(st.verified_at)}.` : `Connected by ${st.method}, not verified yet.`;
      const last = s.last_delivery ? `Last signal: ${s.last_delivery.event}, ${s.last_delivery.status}${s.last_delivery.at ? ` ${ago(s.last_delivery.at)}` : ""}.` : null;
      list.append(h("li", {},
        h("h4", { text: s.name }),
        h("p", { class: `svc-status${ok ? " ok" : ""}`, text: status }),
        h("p", { class: "hint", text: `Knows you as: ${s.subject}${st ? `. Receives: ${st.events.join(", ") || "nothing"}` : ""}` }),
        last ? h("p", { class: "hint", text: last }) : null,
        h("div", { class: "row-actions" },
          st ? h("button", { class: "btn quiet", type: "button", text: "Send test signal", onclick: () => testSignal(s) }) : null,
          st ? h("button", { class: "btn quiet", type: "button", text: st.status === "enabled" ? "Pause" : "Resume",
            onclick: () => setStreamStatus(s, st.status === "enabled" ? "paused" : "enabled") }) : null,
          h("button", { class: "btn danger", type: "button", text: "Unlink", onclick: () => unlinkService(s) }))));
    }
    if (sig.services.length) wrap.append(list);
    wrap.append(h("button", { class: "btn primary", type: "button", text: "Link a service", onclick: linkService }));
    return wrap;
  }

  function incidentsList(sig) {
    if (!sig.incidents.length) {
      return h("p", { class: "hint", text: "None yet. When a phone is reported stolen or missing, you'll see here how fast each service was told." });
    }
    const list = h("ul", { class: "incidents" });
    for (const i of sig.incidents) {
      const stolen = i.level === "high";
      const summary = i.closed_at ? `Trust restored ${ago(i.closed_at)}.`
        : !i.deliveries.length ? "No services were linked yet."
        : i.seconds_to_contain !== null ? `Every linked service had the signal within ${fmtSeconds(i.seconds_to_contain)}.` : "Still delivering…";
      list.append(h("li", {},
        h("div", { class: "incident-head" },
          h("span", { class: `level ${stolen ? "high" : "medium"}`, text: stolen ? "Stolen" : "Missing" }),
          h("strong", { text: i.reason }),
          h("span", { class: "hint" }, i.device_name ? `${i.device_name}, ` : "", timeEl(i.opened_at))),
        h("p", { class: "hint", text: summary }),
        i.deliveries.length ? deliveryList(i, true) : null));
    }
    return list;
  }

  function linkService() {
    const sig = state.signals;
    formModal("Link a service", "Creates credentials a service uses to subscribe to your theft signals over OpenID Shared Signals.", [
      { name: "name", label: "Service name", value: "", maxlength: 60 },
      { name: "subject_email", label: "Your email at that service", type: "email", maxlength: 200, value: sig.owner_email || "",
        hint: "How the service knows you. Leave it blank to use a private ID that's different for every service." },
    ], "Create credentials", "primary", async (values) => {
      const result = await api("/api/signals/services", { method: "POST", body: values });
      setTimeout(() => showCredentials(values.name, result), 0);
      scheduleSignals();
    });
  }

  function copyButton(text, label = "Copy") {
    return h("button", { class: "btn quiet", type: "button", text: label, onclick: async (event) => {
      try { await navigator.clipboard.writeText(text); event.target.textContent = "Copied"; } catch (_) { event.target.textContent = "Select and copy by hand"; }
    } });
  }

  function showCredentials(name, r) {
    const command = `DEMOBANK_TRANSMITTER=${r.issuer} \\\nDEMOBANK_CLIENT_ID=${r.client_id} \\\nDEMOBANK_CLIENT_SECRET=${r.client_secret} \\\npython -m demobank`;
    openModal(`Credentials for ${name}`, (body, close) => {
      body.append(
        h("p", { class: "muted", text: "Copy these now. The secret is stored only as a hash, so it can't be shown again." }),
        h("dl", { class: "facts" },
          h("dt", { text: "Transmitter" }), h("dd", { class: "mono", text: r.metadata_url }),
          h("dt", { text: "Token endpoint" }), h("dd", { class: "mono", text: r.token_url }),
          h("dt", { text: "Client ID" }), h("dd", { class: "mono", text: r.client_id }),
          h("dt", { text: "Client secret" }), h("dd", { class: "mono", text: r.client_secret })),
        h("p", { class: "hint", text: "To try it with Demo Bank, run this in the demobank folder:" }),
        h("pre", { class: "codeblock", text: command }),
        h("div", { class: "form-actions" }, copyButton(r.client_secret, "Copy secret"), copyButton(command, "Copy command"),
          h("button", { class: "btn primary", type: "button", onclick: close, text: "Done" })));
    });
  }

  async function testSignal(service) {
    try {
      const r = await api("/api/signals/test", { method: "POST", body: { client_id: service.client_id } });
      toast(r.sent ? "Test signal sent" : "Nothing sent", r.sent ? `${service.name} should confirm it within a second.` : "That service isn't connected.");
    } catch (e) { toast("Couldn't send a test signal", e.message, "warning"); }
  }

  async function setStreamStatus(service, status) {
    try {
      await api(`/api/signals/services/${encodeURIComponent(service.client_id)}/status`, { method: "POST", body: { status } });
      scheduleSignals();
    } catch (e) { toast("Couldn't change the stream", e.message, "warning"); }
  }

  function unlinkService(service) {
    confirmModal(`Unlink ${service.name}?`, "Its credentials stop working straight away and it won't hear about future thefts.", "Unlink", "danger", async () => {
      await api(`/api/signals/services/${encodeURIComponent(service.client_id)}`, { method: "DELETE" });
      scheduleSignals();
    });
  }

  function adaptersSection(sig) {
    const section = h("section", {}, h("h3", { text: "Services without Shared Signals" }),
      h("p", { class: "hint", text: "Most banks can't receive signals yet, so PhoneHome can also use their own APIs when a theft is confirmed. Credentials stay on your server and are never sent back to the browser. Save first, then test." }));
    for (const adapter of sig.adapters) section.append(adapterForm(adapter));
    return section;
  }

  function adapterForm(a) {
    const form = h("form", { class: "adapter", novalidate: true });
    const inputs = [];
    for (const [key, value] of Object.entries(a.fields)) {
      const input = h("input", { name: key, autocomplete: "off", maxlength: 300 });
      input.value = value || "";
      inputs.push(h("label", { class: "field" }, h("span", { text: ADAPTER_LABELS[key] || key }), input));
    }
    for (const [key, saved] of Object.entries(a.secrets)) {
      inputs.push(h("label", { class: "field" }, h("span", { text: ADAPTER_LABELS[key] || key }),
        h("input", { name: key, type: "password", autocomplete: "off", maxlength: 4096, placeholder: saved ? "Saved. Leave blank to keep it." : "" })));
    }
    const enabled = h("input", { type: "checkbox", name: "enabled", checked: a.enabled });
    const result = h("p", { class: "form-error", role: "status" });
    form.append(h("h4", { text: a.label }), h("p", { class: "hint", text: a.help }), ...inputs,
      h("label", { class: "check-row" }, enabled, h("span", { text: `${a.action} when a phone is reported stolen` })),
      result,
      h("div", { class: "form-actions" },
        h("button", { class: "btn quiet", type: "button", text: "Test connection", onclick: async () => {
          result.textContent = "Testing…";
          try { result.textContent = (await api(`/api/signals/adapters/${a.name}/test`, { method: "POST" })).detail; } catch (e) { result.textContent = e.message; }
        } }),
        h("button", { class: "btn primary", type: "submit", text: "Save" })));
    form.onsubmit = async (event) => {
      event.preventDefault();
      const config = {};
      for (const key of [...Object.keys(a.fields), ...Object.keys(a.secrets)]) config[key] = form.elements.namedItem(key).value;
      try {
        await api(`/api/signals/adapters/${a.name}`, { method: "PUT", body: { enabled: enabled.checked, config } });
        result.textContent = "Saved.";
        form.querySelectorAll("input[type=password]").forEach((input) => {
          if (input.value) input.placeholder = "Saved. Leave blank to keep it.";
          input.value = "";
        });
      } catch (e) { result.textContent = e.message; }
    };
    return form;
  }

  function signalSettingsSection(sig) {
    const enabled = h("input", { type: "checkbox", checked: sig.enabled });
    const auto = h("input", { type: "checkbox", checked: sig.auto_high });
    const email = h("input", { type: "email", autocomplete: "email", maxlength: 200 });
    email.value = sig.owner_email || "";
    const result = h("p", { class: "form-error", role: "status" });
    const form = h("form", { novalidate: true },
      h("label", { class: "check-row" }, enabled, h("span", { text: "Send theft signals to linked services" })),
      h("label", { class: "check-row" }, auto, h("span", { text: "Treat strong evidence as a theft without asking me: a failed Bank Guard check, an unlock during Lost Mode, or a protected app opened in Lost Mode. Otherwise those only raise a warning until you press Report stolen." })),
      h("label", { class: "field" }, h("span", { text: "Default email for linked services" }), email,
        h("span", { class: "hint", text: "Used when you link a service without giving an email." })),
      result,
      h("div", { class: "form-actions" }, h("button", { class: "btn primary", type: "submit", text: "Save" })));
    form.onsubmit = async (event) => {
      event.preventDefault();
      try {
        state.settings = await api("/api/settings", { method: "PUT", body: {
          signals_enabled: enabled.checked ? 1 : 0, signals_auto_high: auto.checked ? 1 : 0, owner_email: email.value.trim() } });
        result.textContent = "Saved.";
        scheduleSignals();
      } catch (e) { result.textContent = e.message; }
    };
    return h("section", {}, h("h3", { text: "How PhoneHome decides" }),
      h("p", { class: "hint", text: "Lost Mode, a SIM swap or a new fingerprint raises a warning (risk level medium). Evidence of a thief raises it to stolen (high): services sign the phone out, stop trusting texts to it and freeze cards. Only you can lower it again." }),
      form);
  }

  // ------------------------------------------------------------ start-up
  let topbarBound = false;

  function bindTopbar() {
    if (topbarBound) return;
    topbarBound = true;
    $("#alerts-btn").addEventListener("click", openAlerts);
    $("#pair-btn").addEventListener("click", openPair);
    $("#settings-btn").addEventListener("click", openSettings);
    $("#signals-btn").addEventListener("click", openSignals);
    $("#sheet-close").addEventListener("click", () => $("#sheet").close());
    $("#sheet").addEventListener("close", () => { state.sheetView = null; });
    $("#device-select").addEventListener("change", (e) => selectDevice(e.target.value));
    $("#lostband-ring").addEventListener("click", () => sendCommand("ring", { seconds: 30 }));
    $("#lostband-off").addEventListener("click", turnOffLostMode);
    $("#logout-btn").addEventListener("click", logout);
  }

  async function logout() {
    try { await api("/api/logout", { method: "POST" }); } catch (_) { /* already signed out */ }
    if (stream) stream.close();
    state.csrf = null;
    showLogin();
  }

  async function enterApp() {
    state.me = await api("/api/me");
    state.csrf = state.me.csrf_token;
    $("#auth").hidden = true;
    $("#app").hidden = false;
    initMap();
    bindTopbar();
    const wanted = /device=([a-f0-9]{24})/.exec(location.hash);
    if (wanted) state.selectedId = wanted[1];
    await refreshAll();
    setTimeout(() => map.invalidateSize(), 0);
    connectStream();
  }

  async function boot() {
    try {
      const status = await api("/api/status");
      if (status.setup_required) { showSetup(); return; }
      await enterApp();
    } catch (e) {
      if (e.status === 401) showLogin();
      else document.body.prepend(h("p", { class: "form-error", text: `The server didn't respond properly: ${e.message}` }));
    }
  }

  boot();
})();
