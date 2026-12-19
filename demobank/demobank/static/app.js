"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const money = new Intl.NumberFormat("en-GB", { style: "currency", currency: "GBP" });
  const views = ["login", "account", "revoked"];
  let lastRevokedReason = "";

  function show(name) {
    for (const view of views) $(`view-${view}`).hidden = view !== name;
  }

  function setMessage(el, text, isError = false) {
    el.textContent = text;
    el.classList.toggle("error", isError);
    el.hidden = !text;
  }

  async function api(path, options = {}) {
    const response = await fetch(path, {
      ...options,
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      credentials: "same-origin",
    });
    let body = null;
    try { body = await response.json(); } catch { body = null; }
    return { ok: response.ok, status: response.status, body };
  }

  function time(seconds) {
    const d = new Date(seconds * 1000);
    return d.toLocaleTimeString("en-GB", { hour12: false }) + "." + String(d.getMilliseconds()).padStart(3, "0");
  }

  // ---------------------------------------------------------------- customer app

  async function loadAccount() {
    const result = await api("/api/account");
    if (result.ok) {
      renderAccount(result.body);
      show("account");
      return;
    }
    const detail = result.body && result.body.detail;
    if (detail && detail.revoked) {
      lastRevokedReason = detail.reason;
      $("revoked-reason").textContent = detail.reason;
      show("revoked");
    } else if (!$("view-revoked").hidden) {
      // stay on the signed-out notice until it's dismissed
    } else {
      show("login");
    }
  }

  function renderAccount(account) {
    $("greeting").textContent = `Hi ${account.first_name}`;
    $("balance").textContent = money.format(account.balance / 100);
    $("card-name").textContent = `Debit card •••• ${account.card.last4}`;
    $("card-note").textContent = account.card.note || (account.card.frozen ? "" : "Ready to use");
    const state = $("card-state");
    state.textContent = account.card.frozen ? "Frozen" : "Active";
    state.classList.toggle("frozen", account.card.frozen);
    $("unfreeze-button").hidden = !(account.card.frozen && account.risk.level === "LOW");

    const banner = $("risk-banner");
    banner.className = "banner";
    if (account.risk.level === "MEDIUM") {
      banner.classList.add("medium");
      banner.textContent = "Your phone may be missing. Payments to new people and text-message resets need an extra check for now.";
      banner.hidden = false;
    } else if (account.risk.level === "HIGH") {
      banner.classList.add("high");
      banner.textContent = "Your phone was reported stolen. Sign-in is paused until you confirm in PhoneHome that it’s back.";
      banner.hidden = false;
    } else {
      banner.hidden = true;
    }

    const list = $("transactions");
    list.replaceChildren(...account.transactions.map((t) => {
      const li = document.createElement("li");
      const what = document.createElement("span");
      what.textContent = t.what;
      const amount = document.createElement("span");
      amount.className = "money" + (t.pence > 0 ? " in" : "");
      amount.textContent = (t.pence > 0 ? "+" : "") + money.format(t.pence / 100);
      li.append(what, amount);
      return li;
    }));
  }

  $("login-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    setMessage($("login-error"), "");
    const result = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({ email: $("login-email").value, password: $("login-password").value }),
    });
    if (!result.ok) {
      setMessage($("login-error"), (result.body && result.body.detail) || "Couldn’t sign in.", true);
      return;
    }
    $("login-password").value = "";
    loadAccount();
  });

  $("reset-button").addEventListener("click", async () => {
    const email = $("login-email").value;
    if (!email) {
      setMessage($("reset-message"), "Enter your email first.", true);
      return;
    }
    const result = await api("/api/reset-password", { method: "POST", body: JSON.stringify({ email }) });
    if (result.body) setMessage($("reset-message"), result.body.message, !result.body.ok);
  });

  $("logout-button").addEventListener("click", async () => {
    await api("/api/logout", { method: "POST" });
    show("login");
  });

  $("revoked-ok").addEventListener("click", () => {
    lastRevokedReason = "";
    show("login");
  });

  $("unfreeze-button").addEventListener("click", async () => {
    const result = await api("/api/card/unfreeze", { method: "POST" });
    if (result.ok) renderAccount(result.body);
  });

  $("transfer-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const result = await api("/api/transfer", {
      method: "POST",
      body: JSON.stringify({ to: $("transfer-to").value, pounds: Number($("transfer-amount").value) }),
    });
    if (result.ok) {
      setMessage($("transfer-message"), "Sent.");
      $("transfer-form").reset();
      renderAccount(result.body);
    } else if (result.status === 401) {
      loadAccount();
    } else {
      setMessage($("transfer-message"), (result.body && result.body.detail) || "Couldn’t send that.", true);
    }
  });

  // ---------------------------------------------------------------- fraud desk

  const levelClass = { HIGH: "high", MEDIUM: "medium", LOW: "low" };

  async function loadDesk() {
    const result = await api("/api/desk");
    if (!result.ok) return;
    const desk = result.body;
    const receiver = desk.receiver;
    const connection = $("connection");
    if (receiver.verified_at) {
      connection.className = "connection ok";
      connection.textContent = `Listening to PhoneHome at ${receiver.transmitter} (${receiver.delivery}). Stream verified at ${time(receiver.verified_at)}.`;
    } else if (receiver.status === "connected") {
      connection.className = "connection ok";
      connection.textContent = `Connected to ${receiver.transmitter}, waiting for the verification signal.`;
    } else {
      connection.className = "connection bad";
      connection.textContent = receiver.error
        ? `Not connected: ${receiver.error}`
        : receiver.transmitter ? `Connecting to ${receiver.transmitter}…` : "Not linked to PhoneHome. Start Demo Bank with a client ID and secret.";
    }

    const risk = $("state-risk");
    risk.textContent = desk.risk;
    risk.className = levelClass[desk.risk] || "";
    $("state-card").textContent = desk.card_frozen ? "Frozen" : "Active";
    $("state-sms").textContent = desk.sms_resets ? "Allowed" : "Paused";
    $("state-sessions").textContent = String(desk.sessions.length);

    const entries = receiver.log.filter((e) => e.kind !== "connected");
    $("log-empty").hidden = entries.length > 0;
    $("log").replaceChildren(...entries.map((entry) => {
      const li = document.createElement("li");
      if (entry.kind === "action" && /HIGH|Signed|Froze|Paused/.test(entry.text)) li.className = "action-high";
      const when = document.createElement("time");
      when.textContent = time(entry.at);
      const body = document.createElement("div");
      if (entry.event) {
        const name = document.createElement("span");
        name.className = "event";
        name.textContent = entry.event;
        body.append(name);
      }
      const action = document.createElement("span");
      action.className = "action";
      action.textContent = entry.text;
      body.append(action);
      li.append(when, body);
      if (entry.reason_admin || entry.txn) {
        const why = document.createElement("span");
        why.className = "why";
        why.textContent = [entry.reason_admin, entry.txn ? `txn ${entry.txn.slice(0, 8)}…` : "", entry.initiating_entity ? `by ${entry.initiating_entity}` : ""]
          .filter(Boolean).join(" · ");
        li.append(why);
      }
      return li;
    }));
  }

  $("connect-button").addEventListener("click", async () => {
    await api("/api/desk/connect", { method: "POST" });
    loadDesk();
  });

  $("reset-demo").addEventListener("click", async () => {
    await api("/api/desk/reset", { method: "POST" });
    show("login");
    refresh();
  });

  // ---------------------------------------------------------------- live updates

  function refresh() {
    loadDesk();
    if ($("view-revoked").hidden || !lastRevokedReason) loadAccount();
  }

  api("/api/desk").then((result) => {
    if (!result.ok) return;
    $("login-email").value = result.body.email;
    if (result.body.demo_password) {
      $("login-password").value = result.body.demo_password;
      $("demo-hint").hidden = false;
    }
  });
  refresh();
  const events = new EventSource("/api/events");
  events.onmessage = refresh;
  setInterval(refresh, 10000);
})();
