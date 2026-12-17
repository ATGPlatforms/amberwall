// Amberwall walking-skeleton page: setup/login + live status over SSE.
"use strict";
const $ = (id) => document.getElementById(id);
const api = (path, opts) => fetch("/api/v1" + path, Object.assign({ headers: { "Content-Type": "application/json" } }, opts));

function fmtBps(n) {
  if (n >= 1e9) return (n / 1.25e8).toFixed(1) + " Gb/s";
  if (n >= 1e6) return (n / 1.25e5).toFixed(1) + " Mb/s";
  if (n >= 1e3) return (n / 125).toFixed(0) + " kb/s";
  return (n * 8) + " b/s";
}

function showDash() {
  $("auth").classList.add("hidden");
  $("dash").classList.remove("hidden");
  const es = new EventSource("/api/v1/stream");
  es.addEventListener("status", (ev) => {
    const st = JSON.parse(ev.data);
    const card = $("wan-card");
    card.className = "card " + (st.wan.state || "unknown");
    $("wan-state").textContent = st.wan.state === "up" ? "connected" : st.wan.state === "down" ? "down" : "unknown";
    $("wan-rates").textContent = "↓ " + fmtBps(st.wan.rxBps) + "  ↑ " + fmtBps(st.wan.txBps);
    $("devices").textContent = st.devices.online + " online / " + st.devices.total;
    $("alarms").textContent = String(st.alarms.new);
  });
}

async function boot() {
  const me = await api("/auth/me");
  if (me.ok) return showDash();
  // First run: GET /auth/state says whether an account exists yet (P16). A
  // probe of POST /auth/setup would now spend one of setup's five attempts
  // a minute (S1).
  const state = await api("/auth/state");
  if (state.ok && (await state.json()).setupDone) $("login-form").classList.remove("hidden");
  else $("setup-form").classList.remove("hidden");
}

$("setup-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await api("/auth/setup", { method: "POST", body: JSON.stringify({ username: $("setup-user").value, password: $("setup-pass").value, setupCode: $("setup-code").value }) });
  if (!r.ok) { $("auth-err").textContent = (await r.json()).error; return; }
  const l = await api("/auth/login", { method: "POST", body: JSON.stringify({ username: $("setup-user").value, password: $("setup-pass").value }) });
  if (l.ok) showDash();
});

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await api("/auth/login", { method: "POST", body: JSON.stringify({ username: $("login-user").value, password: $("login-pass").value }) });
  if (!r.ok) { $("auth-err").textContent = (await r.json()).error; return; }
  showDash();
});

boot();
