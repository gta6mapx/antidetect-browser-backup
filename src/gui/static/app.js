/* =====================================================================
 * AntiDetect dashboard — vanilla JS client for the local FastAPI backend.
 * Design language adapted from persona-studio (MIT):
 * https://github.com/anhnnp/persona-studio (commit d46e984cfbdcd7278063e793e6ab1ad95b8cdc78)
 * API shapes documented in ../README.md
 * =================================================================== */
"use strict";

/* ---------------- API client (same-origin; backend serves statics at "/") ---------------- */
class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function req(method, path, body, opts = {}) {
  let res;
  // Hard timeout: a hung backend must surface as an error, never as
  // infinite "loading" (Dec 12 regression — skeleton forever).
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeout || 20000);
  try {
    res = await fetch(path, {
      method,
      body,
      signal: ctrl.signal,
      headers: { ...(opts.raw ? {} : { "Content-Type": "application/json" }),
                 ...(opts.headers || {}) },
    });
  } catch (e) {
    if (e && e.name === "AbortError")
      throw new ApiError(0, "Backend did not answer in time — check the dashboard window / logs\\antidetect.log");
    throw new ApiError(0, "Backend unreachable — is it running on this host?");
  } finally {
    clearTimeout(timer);
  }
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON body */ }
  if (!res.ok) {
    const msg = (data && data.error) || ("HTTP " + res.status);
    // A wrong CURRENT password also answers 401 — the change-password
    // dialog opts out of the session-expired redirect so it can show
    // the error inline instead of bouncing to /login.
    if (res.status === 401 && !opts.noAuthRedirect
        && !window.location.pathname.startsWith("/login"))
      window.location.href = "/login";  // session expired mid-use
    // Seeded-admin gate hit mid-session (stale page): surface the
    // blocking change-password dialog instead of a dead error toast.
    if (res.status === 403 && msg.startsWith("must_change_password")
        && typeof openChangePassword === "function")
      openChangePassword({ blocking: true });
    throw new ApiError(res.status, msg);
  }
  if (data && data.error) throw new ApiError(res.status, data.error);
  return data;
}

const api = {
  get: (path) => req("GET", path),
  analyticsOverview: (force) => req("GET",
    "/api/analytics/overview" + (force ? "?refresh=1" : "")),
  // Slow-call timeouts = backend budget + margin (the 20s default
  // aborted while the backend was still legitimately working):
  // scraper fetch = 30s feed fallback + 45s library path;
  // stats = 30s feed fetch; one check = check_endpoint's ~2x10s
  // hard cap; bulk check = waves of 10 workers x that cap.
  scraperFetch: (filters) => req("POST", "/api/scraper/fetch",
    JSON.stringify(filters || {}), { timeout: 120000 }),
  scraperStats: () => req("GET", "/api/scraper/stats",
    undefined, { timeout: 45000 }),
  scraperBulkCheck: (proxies, timeout) => req(
    "POST", "/api/scraper/bulk-check",
    JSON.stringify({proxies, timeout}),
    { timeout: Math.ceil(((proxies || []).length || 1) / 10)
        * 2 * (timeout || 10) * 1000 + 30000 }),
  scraperCheck: (p) => req("POST", "/api/scraper/check",
    JSON.stringify(p), { timeout: 45000 }),
  scraperSave: (proxies) => req("POST", "/api/scraper/save", JSON.stringify({proxies})),
  listProfiles: (opts = {}) => {
    const q = new URLSearchParams({
      page: String(opts.page || 1),
      page_size: String(opts.page_size || 100),
      search: opts.search || "",
      group: opts.group || "",
      tag: opts.tag || "",
      multi_tag: opts.multi_tag || "",
    }).toString();
    return req("GET", "/api/profiles?" + q);
  },
  createProfile: (p) => req("POST", "/api/profiles", JSON.stringify(p)),
  deleteProfile: (name) => req("DELETE", "/api/profiles/" + encodeURIComponent(name)),
  getProfile: (name) => req("GET", "/api/profiles/" + encodeURIComponent(name)).then(d => d.profile),
  updateProfile: (name, data) => req("PUT", "/api/profiles/" + encodeURIComponent(name), JSON.stringify(data)),
  // Dec 20: every launch is source-tagged; bulk waves must carry
  // the server-issued confirm token for the confirmed names.
  launch: (name, source, token) => req(
    "POST", "/api/profiles/" + encodeURIComponent(name) + "/launch",
    undefined,
    { headers: { "X-Launch-Source": source || "single",
                 ...(token ? { "X-Bulk-Confirm": token } : {}) } }),
  bulkLaunchConfirm: (names) => req(
    "POST", "/api/profiles/bulk-launch-confirm",
    JSON.stringify({ names })),
  // Backend stop-confirm wait is 12s (+ confirmer work); the
  // frontend must outlast it or a slow close reads as a hang.
  stop: (name) => req("POST",
    "/api/profiles/" + encodeURIComponent(name) + "/stop",
    undefined, { timeout: 45000 }),
  // Health backend budget: network 25s + detection 20s + wire 12s.
  // Default 20s abort made every slow check "Backend did not answer".
  health: (name) => req("GET", "/api/profiles/" + encodeURIComponent(name) + "/health",
    undefined, { timeout: 90000 }),
  warmupScenarios: () => req("GET", "/api/warmup/scenarios").then(d => d.scenarios || []),
  warmupRun: (name, scenario, headless, seedHistory) =>
    req("POST", "/api/warmup/run", JSON.stringify({
      profile_name: name, scenario,
      headless: headless !== false, seed_history: seedHistory !== false })),
  warmupStatus: (name, scenario) => req("GET",
    "/api/warmup/status?profile_name=" + encodeURIComponent(name) +
    "&scenario=" + encodeURIComponent(scenario)),
  listProxies: () => req("GET", "/api/proxies").then(d => d.proxies || []),
  listGroups: () => req("GET", "/api/groups").then(d => d.groups || []),
  createGroup: (p) => req("POST", "/api/groups", JSON.stringify(p)),
  deleteGroup: (name) => req("DELETE", "/api/groups/" + encodeURIComponent(name)),
  assignGroup: (profile, group) => req("POST",
    "/api/profiles/" + encodeURIComponent(profile) + "/group",
    JSON.stringify({ group_name: group })),
  bulkAssignGroup: (names, group) => req("POST",
    "/api/profiles/bulk-assign-group",
    JSON.stringify({ names, group_name: group })),
  sessionStatus: (name) => req("GET",
    "/api/profiles/" + encodeURIComponent(name) + "/session-status"),
  sessionStatusBulk: (names) => req("POST",
    "/api/profiles/session-status-bulk", JSON.stringify({ names }))
    .then(d => d.statuses || {}),
  createProxy: (p) => req("POST", "/api/proxies", JSON.stringify(p)),
  updateProxy: (name, p) => req("PUT", "/api/proxies/" + encodeURIComponent(name), JSON.stringify(p)),
  deleteProxy: (name) => req("DELETE", "/api/proxies/" + encodeURIComponent(name)),
  bulkDeleteProxies: (names) => req("POST", "/api/proxies/bulk-delete", JSON.stringify({names})),
  listTrash: () => req("GET", "/api/trash"),
  restoreTrash: (name) => req("POST", "/api/trash/" + encodeURIComponent(name) + "/restore"),
  purgeTrash: (name) => req("DELETE", "/api/trash/" + encodeURIComponent(name)),
  purgeOldTrash: () => req("POST", "/api/trash/purge"),
  getPreferences: () => req("GET", "/api/preferences"),
  savePreferences: (prefs) => req("POST", "/api/preferences", JSON.stringify({preferences: prefs})),
  // Proxy test = check_endpoint timeout=10 with a ~2x hard cap
  // (20s backend); 45s frontend = budget + margin.
  testProxy: (name) => req("POST",
    "/api/proxies/" + encodeURIComponent(name) + "/test",
    undefined, { timeout: 45000 }),
  testCustomProxy: (ptype, host, port, username, password) =>
    req("POST", "/api/proxies/test-custom", JSON.stringify({
      type: ptype, host, port, username, password }),
      { timeout: 45000 }),
  // Free fetch: 2 sources x 15s + up to 200 candidates checked
  // 10-at-a-time at a ~2x5s cap each (~235s worst case).
  fetchFree: (max) => req("POST", "/api/proxies/fetch-free",
    JSON.stringify({ max: max || 20 }), { timeout: 300000 }),
  randomUA: (os, browser) =>
    req("GET", `/api/fingerprint/random-ua?os=${os || "windows"}&browser=${browser || "chrome"}`),
  bulkImportProxies: (text, type) => req("POST", "/api/proxies/bulk-import",
    JSON.stringify({ text, type })),
  listExtensions: (profile) => req("GET",
    "/api/profiles/" + encodeURIComponent(profile) + "/extensions")
    .then(d => d.extensions || []),
  uploadExtension: (profile, file) => {
    const fd = new FormData();
    fd.append("file", file);
    return req("POST",
      "/api/profiles/" + encodeURIComponent(profile) + "/extensions",
      fd, { raw: true });
  },
  deleteExtension: (profile, ext) => req("DELETE",
    "/api/profiles/" + encodeURIComponent(profile) + "/extensions/" +
    encodeURIComponent(ext)),
  toggleExtension: (profile, ext, enabled) => req("POST",
    "/api/profiles/" + encodeURIComponent(profile) + "/extensions/" +
    encodeURIComponent(ext) + "/toggle",
    JSON.stringify({ enabled })),
  activity: () => req("GET", "/api/activity").then(d => d.activity || []),
  clearActivity: () => req("DELETE", "/api/activity"),
  changePassword: (current, next) => req("POST", "/api/me/password",
    JSON.stringify({ current_password: current, new_password: next }),
    { noAuthRedirect: true }),
  listUsers: () => req("GET", "/api/users").then(d => d.users || []),
  createUser: (username, password, role) => req("POST", "/api/users",
    JSON.stringify({ username, password, role })),
  deleteUser: (username) => req("DELETE",
    "/api/users/" + encodeURIComponent(username)),
  setUserRole: (username, role) => req("POST",
    "/api/users/" + encodeURIComponent(username) + "/role",
    JSON.stringify({ role })),
  exportProfiles: (names) => req("POST", "/api/profiles/export",
    JSON.stringify({ names })),
  importProfiles: (data) => req("POST", "/api/profiles/import",
    JSON.stringify(data)),
  bulkImport: (file, clientTag) => {
    const fd = new FormData();
    fd.append("file", file);
    if (clientTag) fd.append("client_tag", clientTag);
    return req("POST", "/api/bulk/import", fd, { raw: true });
  },
  migrateImport: (file, source) => {
    const fd = new FormData();
    fd.append("file", file);
    if (source) fd.append("source", source);
    return req("POST", "/api/migrate/adspower", fd, { raw: true });
  },
  migrateLiveProfiles: () => req("GET", "/api/migrate/adspower/profiles"),
  migrateFullSession: (body) => req("POST", "/api/migrate/adspower/full-session",
    JSON.stringify(body)),
  /* AdsPower free-plan .txt session import (#3 UI; endpoint contract:
     multipart file + optional profile_name/engine, counts-only result) */
  migrateTxtSession: (file, profileName, engine) => {
    const fd = new FormData();
    fd.append("file", file);
    if (profileName) fd.append("profile_name", profileName);
    if (engine) fd.append("engine", engine);
    return req("POST", "/api/migrate/adspower/txt-session", fd, { raw: true });
  },
  // Export/import launch the profile headless (90s launch budget);
  // default 20s abort hid the result while backend finished.
  cookiesExport: (profile, fmt) =>
    req("POST", "/api/cookies/export", JSON.stringify({ profile, fmt }),
      { timeout: 180000 }),
  cookiesImport: (file, profile, clear) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("profile", profile);
    fd.append("clear", clear ? "true" : "false");
    return req("POST", "/api/cookies/import", fd, { raw: true, timeout: 180000 });
  },
  syncStart: (p) => req("POST", "/api/sync/start", JSON.stringify(p)),
  syncStop: (id) => req("POST", "/api/sync/stop", JSON.stringify({ session_id: id })),
  syncStatus: (id) => req("GET", "/api/sync/status" + (id ? "?session_id=" + encodeURIComponent(id) : "")),
  syncTyping: (id, enabled) => req("POST", "/api/sync/typing", JSON.stringify({ session_id: id, enabled })),
  syncNavigate: (id, url) => req("POST", "/api/sync/navigate", JSON.stringify({ session_id: id, url })),
  profilePicker: () => req("GET", "/api/profile-picker?limit=2000"),
  rpaResume: (id) => req("POST", `/api/rpa/jobs/${encodeURIComponent(id)}/resume`),
  rpaVersions: (id) => req("GET", `/api/rpa/recipes/${encodeURIComponent(id)}/versions`),
  rpaRollback: (id, version) => req("POST", `/api/rpa/recipes/${encodeURIComponent(id)}/rollback`, JSON.stringify({ version })),
  /* RPA (Phase 7) */
  rpaRecipes: () => req("GET", "/api/rpa/recipes").then(d => d.recipes || []),
  rpaCreateRecipe: (body) => req("POST", "/api/rpa/recipes", JSON.stringify(body)),
  rpaDeleteRecipe: (id) => req("DELETE", "/api/rpa/recipes/" + encodeURIComponent(id)),
  rpaRun: (body) => req("POST", "/api/rpa/run", JSON.stringify(body)),
  rpaJobs: () => req("GET", "/api/rpa/jobs").then(d => d.jobs || []),
  rpaJobStatus: (id) => req("GET", "/api/rpa/jobs/" + encodeURIComponent(id)),
  rpaJobStop: (id) => req("POST", "/api/rpa/jobs/" + encodeURIComponent(id) + "/stop"),
  rpaJobAnswer: (id, answer) =>
    req("POST", "/api/rpa/jobs/" + encodeURIComponent(id) + "/answer", JSON.stringify({ answer })),
  rpaInspect: (body) => req("POST", "/api/rpa/inspect", JSON.stringify(body)),
};

/* ---------------- Theme (light/dark) ---------------- */
const THEME_KEY = "ad_theme";
function currentTheme() {
  return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}
function applyThemeIcon() {
  // sun in light mode (click to go dark), moon in dark mode (click to go light)
  const ic = document.getElementById("theme-ic");
  if (ic) ic.innerHTML = currentTheme() === "light" ? "&#9788;" : "&#9790;";
  const btn = document.getElementById("btn-theme");
  if (btn) btn.title = currentTheme() === "light" ? "Switch to dark theme" : "Switch to light theme";
}
function setTheme(t) {
  if (t === "light") document.documentElement.setAttribute("data-theme", "light");
  else document.documentElement.removeAttribute("data-theme");
  try { localStorage.setItem(THEME_KEY, t); } catch { /* private mode */ }
  applyThemeIcon();
}

/* ---------------- Auth ---------------- */
async function requireAuth() {
  // Redirect to /login when there is no valid session.
  try {
    const me = await req("GET", "/api/me");
    const buildEl = document.getElementById("build-ver");
    if (buildEl) {
      buildEl.textContent = "build " + (me.build || "unknown");
      const _authGen = (window.__authGen = (window.__authGen || 0) + 1);
      // E16: surface a genuinely newer build (compare-API verified);
      // a mere difference (rollback/dirty) is labelled, not sold as
      // an update. Fire-and-forget: offline must not block the UI.
      req("GET", "/api/update-check").then(u => {
        // L11: concurrent requireAuth calls stacked the note repeatedly.
        if (_authGen !== window.__authGen) return;
        const note = u.update_available
          ? " · update available (close dashboard, run pc\\update.bat)"
          : u.differs ? " · differs from GitHub main" : "";
        if (note && !buildEl.textContent.includes(note))
          buildEl.textContent += note;
      }).catch(() => {});
    }
    const chip = document.getElementById("user-chip");
    if (chip && me.username) {
      document.getElementById("user-name").textContent = me.username;
      document.getElementById("user-role").textContent = me.role || "";
      chip.hidden = false;
    }
    // Seeded admin password still active: the backend blocks every
    // other /api/ call, so the change dialog is blocking, not a hint.
    if (me.must_change_password) openChangePassword({ blocking: true });
    return me;
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) window.location.href = "/login";
    throw e;
  }
}
async function logout() {
  try { await req("POST", "/api/logout"); } catch { /* already gone */ }
  window.location.href = "/login";
}

/* ---------------- Change password ----------------
 * One dialog, two entries: the permanent user-chip button, and the
 * blocking seeded-admin gate (must_change_password). Blocking mode
 * hides close/cancel and refuses backdrop/Escape dismissal — the
 * backend refuses every other /api/ call until the password
 * changes, so dismissing it would strand a dead dashboard (the
 * Dec 13 lockout: gate existed, dialog did not). */
let _cpBlocking = false;
function openChangePassword({ blocking = false } = {}) {
  const modal = document.getElementById("modal-change-password");
  if (!modal) return;
  if (blocking) _cpBlocking = true;
  // Already up (e.g. auto-refresh keeps hitting the 403 gate):
  // refresh blocking chrome only — never clear typed fields.
  if (!modal.hidden) {
    modal.dataset.blocking = _cpBlocking ? "1" : "";
    for (const id of ["cp-close", "cp-cancel"]) {
      const el = document.getElementById(id);
      if (el) el.hidden = _cpBlocking;
    }
    return;
  }
  modal.dataset.blocking = _cpBlocking ? "1" : "";
  const hint = document.getElementById("cp-hint");
  if (hint) hint.textContent = _cpBlocking
    ? "The seeded admin password must be changed before the dashboard can be used. Enter the current password, then choose a new one."
    : "Change your dashboard password. Other signed-in sessions will be signed out.";
  for (const id of ["cp-close", "cp-cancel"]) {
    const el = document.getElementById(id);
    if (el) el.hidden = _cpBlocking;
  }
  for (const id of ["cp-current", "cp-new", "cp-confirm"]) {
    const el = document.getElementById(id);
    if (el) el.value = "";
  }
  const err = document.getElementById("cp-error");
  if (err) { err.hidden = true; err.innerHTML = ""; }
  openModal("modal-change-password");
  const first = document.getElementById("cp-current");
  if (first) setTimeout(() => first.focus(), 60);
}
function cpShowError(message) {
  const err = document.getElementById("cp-error");
  if (!err) { toast(message, "error"); return; }
  err.innerHTML = `<span class="err">${esc(message)}</span>`;
  err.hidden = false;
}
async function submitChangePassword(e) {
  e.preventDefault();
  const current = document.getElementById("cp-current").value;
  const next = document.getElementById("cp-new").value;
  const confirm = document.getElementById("cp-confirm").value;
  if (!current) { cpShowError("Enter your current password."); return; }
  if (next.length < 8) {
    cpShowError("New password must be at least 8 characters."); return;
  }
  if (next !== confirm) {
    cpShowError("New password and confirmation do not match."); return;
  }
  const submit = document.getElementById("cp-submit");
  if (submit) submit.disabled = true;
  try {
    await api.changePassword(current, next);
  } catch (err) {
    // 401 wrong current / 400 too short / 429 throttled — all shaped
    // {"error": msg} by the backend; shown inline, dialog stays up.
    cpShowError(err.message || "Password change failed.");
    return;
  } finally {
    if (submit) submit.disabled = false;
  }
  const wasBlocking = _cpBlocking;
  _cpBlocking = false;
  const modal = document.getElementById("modal-change-password");
  if (modal) { modal.dataset.blocking = ""; modal.hidden = true; }
  toast("Password changed. Other sessions were signed out.", "success");
  if (wasBlocking) {
    // The gate is lifted: load everything boot could not.
    try { await requireAuth(); } catch { /* list shows the error */ }
    try { state.proxies = await api.listProxies(); } catch { /* non-fatal */ }
    try { await refreshGroups(); } catch { /* non-fatal */ }
    await refreshProfiles();
  }
}

/* ---------------- State ---------------- */
const state = {
  profiles: [],
  proxies: [],
  groups: [],
  query: "",
  tag: null,
  multiTag: null,
  aggregates: null,
  multi_tag_counts: {},            // null = All profiles; "__untagged__" = no tag; else the tag string
  group: "",            // "" = All groups; "__ungrouped__" = no group; else group name
  proxiesLoaded: false,
  syncSessionId: null,  // active sync session, if any
  selected: new Set(),  // bulk-selected profile names (persist across pages)
  page: 1,               // current server-side page
  page_size: 100,        // server page size (pager select: 50/100/200)
  total: 0,              // total profiles matching server filters
  total_pages: 1,
  tag_counts: {},        // server counts across ALL profiles {tag: n, __untagged__: n}
};

/* ---------------- DOM helpers ---------------- */
const $ = (id) => document.getElementById(id);
// Null-safe DOM writes: a missing element (renamed id, stale cached
// HTML) must never wedge rendering — the profile list wedged exactly
// this way when renderStats wrote to a non-existent #list-count.
const setText = (id, value) => { const el = $(id); if (el) el.textContent = value; };
const setHtml = (id, value) => { const el = $(id); if (el) el.innerHTML = value; };
const esc = (s) => String(s == null ? "" : s)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;").replace(/'/g, "&#39;");

function toast(message, kind = "info") {
  const el = document.createElement("div");
  if (kind === "ok") kind = "success";  // legacy callers
  el.className = "ps-toast " + (kind === "error" ? "error" : kind === "success" ? "success" : "");
  const text = document.createElement("span");
  text.textContent = message;
  el.appendChild(text);
  const host = $("toasts");
  if (!host) { console.warn(message); return; }
  // L7: bounded stack, close button, hover pauses dismissal, and
  // errors stay long enough to read (was 4.3s for everything).
  while (host.children.length >= 5) host.firstElementChild.remove();
  const close = document.createElement("button");
  close.type = "button";
  close.className = "ps-toast-close";
  close.setAttribute("aria-label", "Dismiss");
  close.textContent = "✕";
  close.addEventListener("click", () => el.remove());
  el.appendChild(close);
  host.appendChild(el);
  const life = kind === "error" ? 10000 : 4300;
  let fadeTimer = null, removeTimer = null;
  const arm = () => {
    fadeTimer = setTimeout(() => {
      el.style.opacity = "0"; el.style.transition = "opacity .3s";
    }, life - 500);
    removeTimer = setTimeout(() => el.remove(), life);
  };
  const disarm = () => {
    clearTimeout(fadeTimer); clearTimeout(removeTimer);
    el.style.opacity = "";
  };
  el.addEventListener("mouseenter", disarm);
  el.addEventListener("mouseleave", arm);
  arm();
}

/* ---------------- Field validation ---------------- */
// Uses the .ps-in.invalid / [aria-invalid] styles from style.css: mark the
// field, focus it, and tell the owner via the usual toast. The mark clears
// as soon as the owner starts typing in the field again.
function markInvalid(el, message) {
  if (!el) return;
  el.classList.add("invalid", "shake");
  el.setAttribute("aria-invalid", "true");
  el.addEventListener("animationend",
    () => el.classList.remove("shake"), { once: true });
  try { el.focus(); } catch { /* field may be hidden */ }
  if (message) toast(message, "error");
}
function clearInvalid(el) {
  el.classList.remove("invalid", "shake");
  el.removeAttribute("aria-invalid");
}
document.addEventListener("input", (e) => {
  const t = e.target;
  if (t && t.classList && t.classList.contains("invalid")) clearInvalid(t);
});
document.addEventListener("change", (e) => {
  const t = e.target;
  if (t && t.classList && t.classList.contains("invalid")) clearInvalid(t);
});

function relTime(iso) {
  if (!iso) return "—";
  // Accept ISO strings, epoch seconds and epoch milliseconds —
  // users.created_at and activity.ts use different shapes.
  const t = typeof iso === "number"
    ? (iso < 1e12 ? iso * 1000 : iso)
    : new Date(iso).getTime();
  if (isNaN(t)) return "—";
  const s = Math.max(0, Math.floor((Date.now() - t) / 1000));
  if (s < 10) return "just now";
  if (s < 60) return s + "s ago";
  const m = Math.floor(s / 60);
  if (m < 60) return m + "m ago";
  const h = Math.floor(m / 60);
  if (h < 24) return h + "h ago";
  const d = Math.floor(h / 24);
  if (d < 30) return d + "d ago";
  return new Date(t).toLocaleDateString();
}

function scoreClass(score) {
  if (score == null) return "warn";
  if (score >= 80) return "good";
  if (score >= 50) return "warn";
  return "bad";
}

/* ---------------- Rendering ---------------- */
function distinctTags() {
  // Counts come from the server (state.tag_counts covers ALL profiles,
  // not just the current page); keys are client_tags plus "__untagged__".
  return Object.entries(state.tag_counts || {})
    .sort((a, b) => a[0].localeCompare(b[0]));
}

function renderTags() {
  const list = $("tag-list");
  if (!list) return;
  const tags = distinctTags();
  const allCount = tags.reduce((sum, [, n]) => sum + n, 0);
  const allActive = state.tag === null ? " active" : "";
  let html = `<button class="ps-folder${allActive}" data-tag="">
    <span class="ps-tag-ic">&#9638;</span><span class="ps-folder-label">All profiles</span>
    <span class="ps-count">${allCount}</span></button>`;
  for (const [key, n] of tags) {
    const label = key === "__untagged__" ? "Untagged" : key;
    const active = state.tag === key ? " active" : "";
    html += `<button class="ps-folder${active}" data-tag="${esc(key)}">
      <span class="ps-tag-ic">&#9672;</span><span class="ps-folder-label">${esc(label)}</span>
      <span class="ps-count">${n}</span></button>`;
  }
  const multi = Object.entries(state.multi_tag_counts || {})
    .sort((a, b) => a[0].localeCompare(b[0]));
  if (multi.length) {
    html += `<div class="ps-folders-h" style="margin-top:10px">Multi-tags</div>`;
    for (const [key, n] of multi) {
      const active = state.multiTag === key ? " active" : "";
      html += `<button class="ps-folder${active}" data-multi-tag="${esc(key)}">
        <span class="ps-tag-ic">&#127991;</span><span class="ps-folder-label">${esc(key)}</span>
        <span class="ps-count">${n}</span></button>`;
    }
  }
  list.innerHTML = html;
  list.querySelectorAll("[data-tag]").forEach(btn => {
    btn.addEventListener("click", () => {
      const v = btn.dataset.tag;
      state.tag = v === "" ? null : v;
      if (v === "") state.multiTag = null;  // "All profiles" means all
      state.page = 1;
      refreshProfiles(); // tag filtering is server-side now
    });
  });
  list.querySelectorAll("[data-multi-tag]").forEach(btn => {
    btn.addEventListener("click", () => {
      const v = btn.dataset.multiTag;
      state.multiTag = state.multiTag === v ? null : v;
      state.page = 1;
      refreshProfiles();
    });
  });
  const crumb = state.tag === null ? "All profiles"
    : state.tag === "__untagged__" ? "Untagged" : state.tag;
  setText("crumb-tag", crumb);
}

function matches(p) {
  if (state.tag !== null) {
    const key = p.client_tag || "__untagged__";
    if (key !== state.tag) return false;
  }
  if (state.multiTag) {
    if (!(p.tags || []).includes(state.multiTag)) return false;
  }
  if (state.group) {
    const key = p.group_name || "__ungrouped__";
    if (key !== state.group) return false;
  }
  // No client-side search re-filter: the server search matches
  // remark/tags/etc. too, and re-checking name+client_tag here
  // silently dropped server hits the pager still counted.
  return true;
}

function clearProfileFilters() {
  state.query = "";
  state.tag = null;
  state.multiTag = null;
  state.group = "";
  state.page = 1;
  const search = $("search");
  if (search) search.value = "";
  const gf = $("group-filter");
  if (gf) gf.value = "";
  refreshProfiles();
}

function applyGeo(el, geo) {
  if (!el) return;
  if (!geo || geo.error || (!geo.country && !geo.country_code)) {
    el.textContent = "";
    return;
  }
  const cc = String(geo.country_code || "").toUpperCase();
  const flag = /^[A-Z]{2}$/.test(cc)
    ? String.fromCodePoint(...[...cc].map(c => 0x1F1E6 + c.charCodeAt(0) - 65))
    : "";
  const place = [geo.city, geo.country || cc].filter(Boolean).join(", ");
  el.textContent = (flag ? flag + " " : "") + place;
  if (geo.timezone) el.title = geo.timezone;
}

function renderStats() {
  // Fleet-wide aggregates from the server (E6): Running/Proxies used
  // to be page-local / stale; Profiles was the filtered total.
  const agg = state.aggregates || {};
  const profilesTotal = agg.profiles_total != null
    ? agg.profiles_total : state.total;
  const running = agg.running_total != null ? agg.running_total
    : state.profiles.filter(p => p.status === "running").length;
  setText("stat-profiles", profilesTotal);
  setText("stat-profiles-label", state.total !== profilesTotal
      ? `Profiles (showing ${state.total} filtered)` : "Profiles");
  setText("stat-running", running);
  if (agg.proxies_total != null) {
    setText("stat-proxies", agg.proxies_total);
  }
  const filtered = state.total !== profilesTotal;
  setText("list-count", filtered
    ? `${state.total} of ${profilesTotal}` : String(profilesTotal));
}
// Status cell (dot + label). Restored Dec 12: Phase 5 re-added the
// ${statusCell(p)} call in renderTable but the function itself had
// been removed in the AdsPower redesign — every row render threw
// ReferenceError and the profile list never rendered.
function statusCell(p) {
  const st = p.status || "stopped";
  const labels = {
    downloading: "Downloading browser\u2026",
    starting: "Starting\u2026",
    stopping: "Stopping\u2026",
    exit_unconfirmed: "Exit unconfirmed",
    running: p.held_by === "external" ? "Running (external)" : "Running",
    stopped: "Stopped",
  };
  const label = labels[st] || (st.charAt(0).toUpperCase() + st.slice(1));
  return `<span class="ps-status-dot ${esc(st)}"></span><span class="ps-status-label">${esc(label)}</span>`;
}

// L9: proxy_label is "host:port"; an IPv6 host contains colons, so
// split(":")[0] gave a fragment. Bracketed or bare IPv6: drop only
// the trailing :port.
function proxyHostFromLabel(label) {
  const t = String(label || "");
  if (t.startsWith("[")) {
    const close = t.indexOf("]");
    return close > 0 ? t.slice(1, close) : t;
  }
  const first = t.indexOf(":"), last = t.lastIndexOf(":");
  if (first < 0) return t;
  return first === last ? t.slice(0, first) : t.slice(0, last);
}
function renderTable() {
  const body = $("profiles-body");
  if (!body) return;
  const rows = state.profiles.filter(matches);
  if (rows.length === 0) {
    const filtersActive = !!(state.query || state.tag || state.multiTag || state.group);
    const empty = (!filtersActive && state.total === 0)
      ? `<div class="ps-empty"><div>No profiles yet.</div>
         <button class="ps-btn primary sm" id="empty-new">+ Create one</button></div>`
      : `<div class="ps-empty"><div>No profiles match your search or tag filter.</div>
         <button class="ps-btn ghost sm" id="empty-clear-filters">Clear filters</button></div>`;
    body.innerHTML = `<tr><td colspan="11">${empty}</td></tr>`;
    const b = $("empty-new");
    if (b) b.addEventListener("click", () => showView("new-profile"));
    const cf = $("empty-clear-filters");
    if (cf) cf.addEventListener("click", clearProfileFilters);
    renderBulkBar();  // L9: bulk bar/select-all must not go stale
    renderPagination();
    return;
  }
  body.innerHTML = rows.map((p, idx) => {
    const name = esc(p.name);
    const starting = p.status === "starting" || p.status === "downloading";
    const running = p.status === "running";
    const dl = p.status === "downloading";
    // IP with geo (from proxy).
    let ipHtml = `<span class="ps-proxy off">—</span>`;
    if (p.proxy_label && p.proxy_label !== "Direct") {
      const host = proxyHostFromLabel(p.proxy_label);
      ipHtml = `<div class="ps-ip"><span class="ps-proxy"><span class="ps-proxy-ic">&#8646;</span>${esc(p.proxy_label)}</span><span class="ps-geo" data-host="${esc(host)}"></span></div>`;
    }
    const stopping = p.status === "stopping";
    const exitUnconfirmed = p.status === "exit_unconfirmed";
    const actionBtn = starting
      ? `<button class="ps-btn ghost sm" disabled>${dl ? "Downloading…" : (p.phase === "queued" ? "Queued…" : "Starting…")}</button> <button class="ps-btn danger sm" data-act="stop">⏹ Cancel</button>`
      : running
        ? `<button class="ps-btn danger sm" data-act="stop">⏹ Close</button>`
        : stopping
          ? `<button class="ps-btn ghost sm" disabled>Stopping…</button>`
          : exitUnconfirmed
            ? `<button class="ps-btn danger sm" data-act="stop" title="Browser exit not confirmed yet — retry Stop">⏹ Retry Close</button>`
            : `<button class="ps-btn primary sm" data-act="launch">🛡 Open</button>`;
    const tagParts = [];
    if (p.client_tag) tagParts.push(`<span class="ps-tag">${esc(p.client_tag)}</span>`);
    for (const t of (p.tags || [])) {
      tagParts.push(`<span class="ps-tag">🏷 ${esc(t)}</span>`);
    }
    const tag = tagParts.length ? tagParts.join(" ") : `—`;
    const group = p.group_name
      ? `<span class="ps-tag group">${esc(p.group_name)}</span>`
      : `Ungrouped`;
    const remark = p.remark ? esc(p.remark) : "—";
    const platform = p.platform_acct
      ? esc(PLATFORM_NAMES[p.platform_acct] || p.platform_acct)
      : "—";
    return `<tr data-name="${name}">
      <td><input type="checkbox" class="row-select" data-name="${name}"${state.selected.has(p.name) ? " checked" : ""}></td>
      <td class="dim">${(state.page - 1) * state.page_size + idx + 1}</td>
      <td>${statusCell(p)}</td>
      <td>${group}</td>
      <td><div class="ps-name-row"><span class="ps-name">${name}</span>${running ? ' <span class="ps-dot-live"></span>' : ''}${p.identity_health && p.identity_health.status !== "ok" ? ` <span class="ps-error" title="Identity readback ${esc(p.identity_health.status)}: ${esc((p.identity_health.drift_fields || []).join(", "))}">⚠ identity</span>` : ""}${p.error ? ` <span class="ps-error" title="${esc(p.error)}">⚠ ${esc(p.error.slice(0, 60))}</span>` : ""}</div></td>
      <td>${ipHtml}</td>
      <td><span class="ps-mono dim">${esc(relTime(p.last_used))}</span></td>
      <td>${platform}</td>
      <td>${tag}</td>
      <td class="dim">${remark}</td>
      <td><div class="ps-actions" style="justify-content:flex-end">
        ${actionBtn}
        <button class="ps-btn ghost sm" data-act="menu" title="More actions">⋮</button>
      </div></td>
    </tr>`;
  }).join("");
  body.querySelectorAll("tr[data-name]").forEach(tr => {
    const name = tr.dataset.name;
    tr.querySelectorAll("[data-act]").forEach(btn => {
      btn.addEventListener("click", (e) => onAction(name, btn.dataset.act, e));
    });
    const cb = tr.querySelector(".row-select");
    if (cb) cb.addEventListener("change", () => {
      if (cb.checked) state.selected.add(name);
      else state.selected.delete(name);
      renderBulkBar();
    });
  });
  window.__geoCache = window.__geoCache || new Map();
  const geoCache = window.__geoCache;
  // Geo lookup for proxy hosts (flags), cached 10 minutes per host
  // (E6: was session-long, IPv4-only; hostname proxies now resolve
  // server-side too).
  body.querySelectorAll(".ps-geo[data-host]").forEach(async el => {
    const host = el.dataset.host;
    if (!host) return;
    const cached = geoCache.get(host);
    if (cached && Date.now() - cached.at < 600000) {
      applyGeo(el, cached.value); return;
    }
    try {
      const r = await req("GET", `/api/geoip/${encodeURIComponent(host)}`);
      geoCache.set(host, { at: Date.now(), value: r });
      applyGeo(el, r);
    } catch {
      geoCache.set(host, { at: Date.now(), value: null });
    }
  });
  renderBulkBar();
  renderPagination();
}

// Server-side pagination footer (1000+ profiles).
function renderPagination() {
  let foot = $("profiles-pager");
  if (!foot) {
    const wrap = $("table-wrap");
    if (!wrap) return;
    foot = document.createElement("div");
    foot.id = "profiles-pager";
    foot.className = "ps-pager";
    wrap.appendChild(foot);
  }
  const total = state.total, tp = state.total_pages, pg = state.page;
  foot.innerHTML = `
    <span class="ps-pager-info">${total} profile${total === 1 ? "" : "s"}</span>
    <label class="ps-pager-size">Per page
      <select id="pg-size" class="ps-select">
        ${[50, 100, 200].map(n => `<option value="${n}"${n === state.page_size ? " selected" : ""}>${n}</option>`).join("")}
      </select>
    </label>
    <span class="ps-pager-btns">
      <button class="ps-btn ghost sm" id="pg-prev" ${pg <= 1 ? "disabled" : ""}>‹ Prev</button>
      <span class="ps-pager-page">Page ${pg} / ${tp}</span>
      <button class="ps-btn ghost sm" id="pg-next" ${pg >= tp ? "disabled" : ""}>Next ›</button>
    </span>`;
  const prev = $("pg-prev"), next = $("pg-next");
  if (prev) prev.addEventListener("click", () => { if (state.page > 1) { state.page--; refreshProfiles(); } });
  if (next) next.addEventListener("click", () => { if (state.page < state.total_pages) { state.page++; refreshProfiles(); } });
  const sizeSel = $("pg-size");
  if (sizeSel) sizeSel.addEventListener("change", () => {
    state.page_size = parseInt(sizeSel.value, 10) || 100;
    state.page = 1;
    refreshProfiles();
  });
}

/* ---------------- Bulk selection ---------------- */
function renderBulkBar() {
  const bar = $("bulk-bar");
  if (!bar) return;
  const n = state.selected.size;
  bar.hidden = n === 0;
  setText("bulk-count", `${n} selected`);
  const sa = $("select-all");
  if (sa) {
    const visible = state.profiles.filter(matches).map(p => p.name);
    sa.checked = visible.length > 0 && visible.every(v => state.selected.has(v));
    sa.indeterminate = !sa.checked && visible.some(v => state.selected.has(v));
  }
}

function selectedNames() {
  // The selection is a persistent set of names across pages, searches
  // and tag filters; bulk actions act on the whole set. (Deletes prune
  // their names from the set as they succeed.)
  return [...state.selected];
}

// L6: bulk failures name the profile and the reason (capped list).
function bulkFailText(failed) {
  const shown = failed.slice(0, 5)
    .map(f => f.name + (f.err ? ": " + f.err : "")).join("; ");
  return shown + (failed.length > 5
    ? `; and ${failed.length - 5} more` : "");
}
async function bulkLaunch() {
  // Re-entry guard: a second click while waves run must not start
  // a second set of waves.
  if (window._bulkLaunching) return;
  const names = selectedNames();
  if (names.length === 0) { toast("No profiles selected", "error"); return; }
  window._bulkLaunching = true;
  try {
    await bulkLaunchWaves(names);
  } finally {
    window._bulkLaunching = false;
  }
}

async function bulkLaunchWaves(names) {
  // Dec 20: other profiles seemed to start by themselves. The
  // selection persists across pages/filters, so an accidental
  // bulk Launch click starts every selected profile in waves.
  // Confirm with the exact names first; single Open never asks.
  if (!(await psConfirm({
    title: `Launch ${names.length} profiles?`,
    body: names.slice(0, 10).join(", ")
      + (names.length > 10 ? ` and ${names.length - 10} more` : ""),
    confirmLabel: "Launch all",
    focusCancel: true,
  }))) return;
  // Dec 20: pending waves must be cancellable — Stop bumps the
  // generation and no further wave launches ("bake kud hote han
  // 1 by 1" was waves + server queue starting profiles long
  // after the click, with no way to cancel).
  let confirmToken = null;
  try {
    const issued = await api.bulkLaunchConfirm(names);
    confirmToken = issued && issued.confirm_token;
  } catch (e) {
    toast("Bulk launch refused — " + (e.message || e), "error");
    return;
  }
  if (!confirmToken) {
    toast("Bulk launch refused — no confirm token", "error");
    return;
  }
  const gen = (window._bulkLaunchGen = (window._bulkLaunchGen || 0) + 1);
  // Remember the wave names: selection is cleared below, but Stop
  // must still be able to cancel server-queued launches by name.
  window._bulkLaunchNames = names.slice();
  state.selected.clear(); renderBulkBar();
  // Smart: stagger launches to avoid overwhelming the system.
  // Launch in waves of 3 with 2s delay between waves.
  const WAVE = 3, DELAY_MS = 2000;
  let ok = 0, failed = [];
  toast(`Launching ${names.length} profiles in waves...`, "info");
  for (let i = 0; i < names.length; i += WAVE) {
    if (gen !== window._bulkLaunchGen) {
      toast("Bulk launch cancelled — remaining profiles not started", "info");
      break;
    }
    const wave = names.slice(i, i + WAVE);
    const results = await Promise.allSettled(
      wave.map(n => api.launch(n, "bulk", confirmToken).then(() => n).catch(e => { throw {name: n, err: e}; }))
    );
    for (const r of results) {
      if (r.status === "fulfilled") ok++;
      else failed.push({ name: r.reason.name || "?",
                         err: r.reason.err && (r.reason.err.message || r.reason.err) });
    }
    if (i + WAVE < names.length) await new Promise(r => setTimeout(r, DELAY_MS));
  }
  if (failed.length) toast(`Launched ${ok}, failed — ${bulkFailText(failed)}`, "error");
  else toast(`Launched ${ok} profiles`, "success");
  await refreshProfiles();
}

async function bulkStop() {
  // Cancel any pending bulk-launch waves first.
  window._bulkLaunchGen = (window._bulkLaunchGen || 0) + 1;
  // Include the running wave's names (selection was cleared when
  // the waves started) so queued launches get cancelled too.
  const names = [...new Set([
    ...selectedNames(), ...(window._bulkLaunchNames || [])])];
  window._bulkLaunchNames = [];
  if (names.length === 0) { toast("No profiles selected", "error"); return; }
  // Smart: stop all in parallel (fast).
  const results = await Promise.allSettled(names.map(n => api.stop(n)));
  // Fulfilled is not stopped: only a proven "stopped" status
  // counts; stopping/exit_unconfirmed is reported, not hidden.
  const ok = results.filter(r => r.status === "fulfilled"
    && r.value && r.value.status === "stopped").length;
  const failed = results.map((r, i) => r.status === "rejected"
    ? { name: names[i], err: r.reason && (r.reason.message || r.reason) }
    : (r.value && r.value.status === "stopped" ? null
      : { name: names[i],
          err: "close not confirmed ("
            + ((r.value && r.value.status) || "unknown") + ")" })
    ).filter(Boolean);
  if (failed.length)
    toast(`Stopped ${ok}/${names.length}, failed — ${bulkFailText(failed)}`, "error");
  else toast(`Stopped ${ok}/${names.length}`, "success");
  await refreshProfiles();
}

async function bulkDelete() {
  const names = selectedNames();
  if (names.length === 0) { toast("No profiles selected", "error"); return; }
  if (!(await psConfirm({
    title: `Delete ${names.length} profiles?`,
    body: "The selected profiles will move to Trash — you can restore them from there.",
    confirmLabel: "Delete", danger: true,
  }))) return;
  // Smart: delete in parallel batches, track progress.
  let ok = 0, failed = [];
  const BATCH = 5;
  for (let i = 0; i < names.length; i += BATCH) {
    const batch = names.slice(i, i + BATCH);
    const results = await Promise.allSettled(
      batch.map(n => api.deleteProfile(n).then(() => {
        state.selected.delete(n); return n;
      }).catch(e => { throw { name: n, err: e }; }))
    );
    for (const r of results) {
      if (r.status === "fulfilled") ok++;
      else failed.push({ name: r.reason.name || "?",
                         err: r.reason.err && (r.reason.err.message || r.reason.err) });
    }
  }
  if (failed.length) toast(`Deleted ${ok}, failed — ${bulkFailText(failed)}`, "error");
  else toast(`Deleted ${ok} profiles`, "success");
  await refreshProfiles();
  renderBulkBar();
}

async function bulkExport() {
  const names = selectedNames();
  if (names.length === 0) return;
  try {
    const data = await api.exportProfiles(names);
    const blob = new Blob([JSON.stringify(data, null, 2)],
      { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `profiles-export-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    toast(`Exported ${data.count} profiles`, "success");
  } catch (e) { toast("Export failed: " + (e.message || e), "error"); }
}

function openBulkEdit() {
  const names = selectedNames();
  if (names.length === 0) return;
  $("bulk-edit-count").textContent = `${names.length} profiles selected`;
  // Populate group + proxy dropdowns.
  const gsel = $("bulk-group");
  gsel.innerHTML = `<option value="__keep__">Keep unchanged</option>
    <option value="">Ungrouped</option>` +
    state.groups.map(g => `<option value="${esc(g.name)}">${esc(g.name)}</option>`).join("");
  loadProxyOptions("bulk-proxy", true);
  openModal("modal-bulk-edit");
}

async function submitBulkEdit(e) {
  e.preventDefault();
  const names = selectedNames();
  const groupVal = $("bulk-group").value;
  const proxyVal = $("bulk-proxy").value;
  const tagVal = $("bulk-edit-tag").value.trim();
  const changeGroup = groupVal !== "__keep__";
  const changeProxy = proxyVal !== "__keep__";
  const changeTag = tagVal !== "";
  if (!changeGroup && !changeProxy && !changeTag) {
    toast("Nothing to change", "error");
    return;
  }
  let ok = 0;
  const failed = [];
  for (const name of names) {
    try {
      const payload = {};
      if (changeTag) payload.client_tag = tagVal;
      if (changeProxy) payload.proxy_name = proxyVal;
      if (changeGroup) payload.group_name = groupVal || null;
      await api.updateProfile(name, payload);
      ok++;
    } catch (e) { failed.push({ name, err: e.message || e }); }
  }
  if (failed.length)
    toast(`Updated ${ok}/${names.length}, failed — ${bulkFailText(failed)}`, "error");
  else toast(`Updated ${ok}/${names.length}`, "success");
  // L6: if everything failed the modal stays open so the user can
  // fix the input and retry instead of re-selecting.
  if (ok > 0) $("modal-bulk-edit").hidden = true;
  await refreshProfiles();
}

/* ---------------- Bulk move-to-group (bulk-assign-group endpoint) -------- */
function openBulkGroup() {
  const names = selectedNames();
  if (names.length === 0) return;
  $("bulk-group-count").textContent = `${names.length} profiles selected`;
  const sel = $("bulk-group-target");
  sel.innerHTML = `<option value="">Ungrouped</option>` +
    state.groups.map(g => `<option value="${esc(g.name)}">${esc(g.name)}</option>`).join("");
  const box = $("bulk-group-result");
  box.hidden = true;
  box.innerHTML = "";
  openModal("modal-bulk-group");
}

async function submitBulkGroup(e) {
  e.preventDefault();
  const names = selectedNames();
  if (names.length === 0) return;
  const group = $("bulk-group-target").value || null;
  const box = $("bulk-group-result");
  try {
    const res = await api.bulkAssignGroup(names, group);
    const errors = res.errors || {};
    const failed = Object.keys(errors).length;
    box.hidden = false;
    box.innerHTML =
      `<span class="ok">Moved: ${res.assigned || 0}</span>` +
      (failed ? ` &middot; <span class="err">Failed: ${failed}</span>` +
        `<ul>${Object.entries(errors).slice(0, 12).map(([n, m]) =>
          `<li>${esc(n)}: ${esc(m)}</li>`).join("")}</ul>` : "");
    toast(`Moved ${res.assigned || 0}/${names.length} profiles` +
      (failed ? ` (${failed} failed)` : ""),
      failed ? "info" : "success");
    if (!failed) $("modal-bulk-group").hidden = true;
    await refreshGroups();
    await refreshProfiles();
  } catch (err) {
    box.hidden = false;
    box.innerHTML = `<span class="err">Move failed: ${esc(err.message || err)}</span>`;
    toast("Move failed: " + (err.message || err), "error");
  }
}

/* ---------------- Session status (health modal surfaces) ---------------- */
function sessionStatusRow(label, s) {
  const st = (s && s.status) || "error";
  const ok = st === "healthy";
  const bits = [];
  if (s && s.detail) bits.push(esc(s.detail));
  if (s && s.cookie_kb != null) bits.push(`${s.cookie_kb} KB cookies`);
  if (s && s.age_days != null) bits.push(`${s.age_days} days old`);
  if (s && Array.isArray(s.google_session_cookies) &&
      s.google_session_cookies.length)
    bits.push(`Google cookies: ${s.google_session_cookies.map(esc).join(", ")}`);
  return `<div class="ps-check ${ok ? "ok" : "fail"}">
    <span class="ps-check-ic">${ok ? "&#10003;" : "!"}</span>
    <div><div class="ps-check-name">${esc(label)} — ${esc(st)}</div>
    ${bits.length ? `<div class="ps-check-detail">${bits.join(" · ")}</div>` : ""}
    </div></div>`;
}

function renderSessionStatus(s) {
  return `<div class="ps-health-sec">Session</div>
    <div class="ps-check-list">${sessionStatusRow("Login session", s)}</div>`;
}

async function openBulkSessionStatus() {
  const names = selectedNames();
  if (names.length === 0) return;
  const gen = (window.__healthGen = (window.__healthGen || 0) + 1);
  $("health-title").textContent = `Session status — ${names.length} profiles`;
  $("health-body").innerHTML = `<div class="ps-empty">Checking sessions&hellip;</div>`;
  openModal("modal-health");
  try {
    const statuses = await api.sessionStatusBulk(names);
    if (gen !== window.__healthGen || $("modal-health").hidden) return;
    $("health-body").innerHTML =
      `<div class="ps-check-list">${names.map(n =>
        sessionStatusRow(n, statuses[n] || { status: "error",
          detail: "No result returned" })).join("")}</div>`;
  } catch (e) {
    if (gen !== window.__healthGen || $("modal-health").hidden) return;
    $("health-body").innerHTML =
      `<div class="ps-empty">Session check failed: ${esc(e.message || e)}</div>`;
  }
}

/* ---------------- Edit Proxy tab (AdsPower-style) ---------------- */
/* (Segmented tab clicks handled by the document delegation listener below.) */

if ($("edit-px-test")) $("edit-px-test").addEventListener("click", async () => {
  const resEl = $("edit-px-result");
  const custom = !$("edit-proxy-custom").hidden;
  resEl.textContent = "Testing…";
  resEl.style.color = "var(--dim)";
  try {
    let ok, latency, exitIp, errMsg, typeUpdated;
    if (custom) {
      const host = $("edit-px-host").value.trim();
      const port = parseInt($("edit-px-port").value, 10);
      if (!host || !port) {
        resEl.textContent = "Enter host and port first.";
        resEl.style.color = "#ff453a";
        return;
      }
      const r = await api.testCustomProxy(
        $("edit-px-type").value || "http", host, port,
        $("edit-px-user").value.trim(), $("edit-px-pass").value);
      ok = r.ok; latency = r.latency_ms; exitIp = r.exit_ip; errMsg = r.error;
      if (r.detected_type) {
        // The endpoint works as a different protocol — reflect it in the
        // form so saving keeps the working type.
        $("edit-px-type").value = r.detected_type;
        typeUpdated = r.detected_type;
      }
    } else {
      const name = $("edit-proxy").value;
      if (!name) {
        resEl.textContent = "Select a proxy first.";
        resEl.style.color = "#ff453a";
        return;
      }
      const r = await api.testProxy(name);
      ok = r.ok; latency = r.latency_ms; exitIp = r.exit_ip; errMsg = r.error;
      typeUpdated = r.type_updated;
    }
    if (ok) {
      resEl.textContent = `✓ OK${latency != null ? ` (${latency}ms)` : ""}` +
        (exitIp ? ` · ${exitIp}` : "") +
        (typeUpdated ? ` · type fixed to ${String(typeUpdated).toUpperCase()}` : "");
      resEl.style.color = "#30d158";
    } else {
      resEl.textContent = "✗ Failed" + (errMsg ? `: ${errMsg}` : "");
      resEl.style.color = "#ff453a";
    }
  } catch (err) {
    resEl.textContent = "Error: " + (err.message || err);
    resEl.style.color = "#ff453a";
  }
});

if ($("edit-px-test-saved")) $("edit-px-test-saved").addEventListener("click", () => testSavedProxyUI("edit-proxy", "edit-px-result-saved"));

/* ---------------- Edit Fingerprint tab (AdsPower-style) ---------------- */
// Event delegation for reliability — single document listener handles
// all pill/toggle/segmented clicks inside the Edit modal.
document.addEventListener("click", (e) => {
  const pill = e.target.closest("#modal-edit .ps-pill");
  if (pill) {
    const group = pill.closest(".ps-pills");
    if (group) {
      group.querySelectorAll(".ps-pill").forEach(p =>
        p.classList.remove("active"));
      pill.classList.add("active");
      if (group.id === "edit-tz-mode")
        $("edit-tz").hidden = pill.dataset.val !== "custom";
      if (group.id === "edit-lang-mode")
        $("edit-locale").hidden = pill.dataset.val !== "custom";
      if (group.id === "edit-screen-mode") {
        $("edit-screen-preset").hidden = pill.dataset.val !== "predefined";
        $("edit-screen-custom").hidden = pill.dataset.val !== "custom";
      }
      if (group.id === "edit-loc-mode" && $("edit-loc-custom"))
        $("edit-loc-custom").hidden = pill.dataset.val !== "custom";
      if (group.id === "edit-displang-mode" && $("edit-display-locale"))
        $("edit-display-locale").hidden = pill.dataset.val !== "custom";
      if (group.id === "edit-fonts-mode" && $("edit-fonts"))
        $("edit-fonts").hidden = pill.dataset.val !== "custom";
      e.preventDefault();
      return;
    }
  }
  const tgl = e.target.closest("#modal-edit .ps-toggle");
  if (tgl) {
    tgl.classList.toggle("on");
    tgl.setAttribute("aria-checked", tgl.classList.contains("on"));
    e.preventDefault();
    return;
  }
  const seg = e.target.closest("#edit-proxy-mode .ps-seg-btn");
  if (seg) {
    document.querySelectorAll("#edit-proxy-mode .ps-seg-btn").forEach(b =>
      b.classList.toggle("active", b === seg));
    const mode = seg.dataset.val;
    $("edit-proxy-saved").hidden = mode !== "saved";
    $("edit-proxy-custom").hidden = mode !== "custom";
    e.preventDefault();
    return;
  }
  // Edit modal tab switching (General/Proxy/Fingerprint/Extensions/Platform).
  const etab = e.target.closest("#edit-tabs .ps-tab");
  if (etab) {
    document.querySelectorAll("#edit-tabs .ps-tab").forEach(x =>
      x.classList.toggle("active", x === etab));
    document.querySelectorAll("#form-edit .ps-tabpane").forEach(pn =>
      pn.classList.toggle("active", pn.dataset.pane === etab.dataset.tab));
    e.preventDefault();
    return;
  }
  // OS pills (General tab).
  const osp = e.target.closest("#edit-os-pills .ps-os-pill");
  if (osp && !osp.disabled) {
    document.querySelectorAll("#edit-os-pills .ps-os-pill").forEach(x =>
      x.classList.toggle("active", x === osp));
    regenEditUaIfMismatched();
    e.preventDefault();
    return;
  }
});
// Show more.
if ($("edit-fp-more")) $("edit-fp-more").addEventListener("click", () => {
  const adv = $("edit-fp-advanced");
  adv.hidden = !adv.hidden;
  $("edit-fp-more").textContent = adv.hidden ? "Show more ∨" : "Show less ∧";
});
// UA copy button.
if ($("edit-ua-copy")) $("edit-ua-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("edit-ua").value);
    toast("User-Agent copied", "success");
  } catch { toast("Copy failed", "error"); }
});
// Renderer shuffle — backend picks from OSS spoofer's known-good list.
if ($("edit-renderer-shuffle")) $("edit-renderer-shuffle").addEventListener("click", async () => {
  try {
    const resp = await req("GET", "/api/fingerprint/random-renderer");
    $("edit-webgl-renderer").value = resp.renderer;
    const vmap = { "Intel": "Google Inc. (Intel)", "NVIDIA": "Google Inc. (NVIDIA)", "AMD": "Google Inc. (AMD)" };
    for (const k of Object.keys(vmap)) {
      if (resp.renderer.includes(k)) { $("edit-webgl-vendor").value = vmap[k]; break; }
    }
    toast("New renderer", "success");
  } catch { toast("Failed", "error"); }
});
// Merge cookie: append pasted JSON to existing cookies.
if ($("edit-cookie-merge")) $("edit-cookie-merge").addEventListener("click", () =>
  mergeCookiesInto("edit-cookie"));
// Paste proxy from clipboard (host:port:user:pass format).
if ($("edit-px-paste")) $("edit-px-paste").addEventListener("click", () =>
  pasteProxyInto("edit-px-"));
// Refresh Change IP URL (open it to rotate IP).
if ($("edit-px-refresh-url")) $("edit-px-refresh-url").addEventListener("click", () =>
  changeIpRequest($("edit-px-changeurl").value));
// Add Platform Account (AdsPower-style).
const PLATFORM_NAMES = {
  facebook: "Facebook", google: "Google", youtube: "YouTube",
  tiktok: "TikTok", instagram: "Instagram", twitter: "Twitter/X",
  amazon: "Amazon", other: "Other",
};
function renderPlatformList() {
  renderPlatformChip("edit-platform-acct", "edit-platform-list");
}
if ($("edit-add-platform")) $("edit-add-platform").addEventListener("click", () => {
  $("edit-platform-acct").hidden = false;
  $("edit-platform-acct").focus();
});
if ($("edit-platform-acct")) $("edit-platform-acct").addEventListener("change", renderPlatformList);

function editPillVal(id) {
  const el = document.querySelector(`#${id} .ps-pill.active`);
  return el ? el.dataset.val : null;
}
function editToggleOn(val) {
  const el = document.querySelector(`#modal-edit .ps-toggle[data-val="${val}"]`);
  return el ? el.classList.contains("on") : false;
}
function uaCoherent(ua, os, browser) {
  if (!ua) return false;
  const osOk = os === "windows" ? ua.includes("Windows NT")
    : os === "macos" ? (ua.includes("Macintosh") || ua.includes("Mac OS X"))
    : (ua.includes("Linux") || ua.includes("X11"));
  const brOk = browser === "chrome" ? ua.includes("Chrome/")
    : ua.includes("Firefox/");
  return osOk && brOk;
}
// M3: only the LATEST UA request may land. Rapid OS/engine switches
// used to let the slower earlier reply overwrite the newer UA,
// recreating the UA/OS mismatch. Returns null for a stale reply.
function npUaRequest(os, browser) {
  const gen = (window.__npUaGen = (window.__npUaGen || 0) + 1);
  return api.randomUA(os, browser)
    .then(r => (gen === window.__npUaGen ? r : null));
}
function editUaRequest(os, browser) {
  const gen = (window.__editUaGen = (window.__editUaGen || 0) + 1);
  return api.randomUA(os, browser)
    .then(r => (gen === window.__editUaGen ? r : null));
}
async function regenEditUaIfMismatched() {
  if (window.__editUaDirty) return;  // user-typed UA is theirs
  const os = editOsVal();
  const browser = ($("edit-browser")?.value || "camoufox") === "patchright"
    ? "chrome" : "firefox";
  if (uaCoherent($("edit-ua").value, os, browser)) return;
  try {
    const r = await editUaRequest(os, browser);
    if (r && !window.__editUaDirty && editOsVal() === os)
      $("edit-ua").value = r.user_agent;
  } catch { /* backend coherence guard still protects save */ }
}
function editOsVal() {
  const el = document.querySelector("#edit-os-pills .ps-os-pill.active");
  return el ? el.dataset.val : "windows";
}
// General tab: counters + kernel note.
function updateEditCounters() {
  const n = $("edit-display-name");
  if (n) $("edit-name-counter").textContent = `${n.value.length} / 100`;
  const r = $("edit-remark");
  if (r) $("edit-remark-counter").textContent = `${r.value.length} / 2000`;
}
function updateKernelNote() {
  const b = $("edit-browser");
  const note = $("edit-kernel-note");
  if (!b || !note) return;
  note.textContent = b.value === "camoufox"
    ? "Firefox kernel (Camoufox) — version in Overview"
    : "Chromium kernel (Patchright) — version in Overview";
}
document.addEventListener("input", (e) => {
  if (e.target.id === "edit-display-name" || e.target.id === "edit-remark")
    updateEditCounters();
});
document.addEventListener("change", (e) => {
  if (e.target.id === "edit-browser") {
    updateKernelNote();
    regenEditUaIfMismatched();
  }
});
document.addEventListener("input", (e) => {
  if (e.target.id === "edit-ua") window.__editUaDirty = true;
});

/* ---- Shared create/edit form helpers ---- */
// Parse proxy clipboard text: scheme://user:pass@host:port,
// user:pass@host:port, host:port:user:pass (password may contain
// colons), or host:port. Returns null when it doesn't parse.
function parseProxyText(text) {
  const raw = (text || "").trim();
  if (!raw) return null;
  let type = null, rest = raw;
  const scheme = /^(https?|socks5|socks4):\/\//i.exec(raw);
  if (scheme) { type = scheme[1].toLowerCase(); rest = raw.slice(scheme[0].length); }
  let user = "", pass = "";
  const at = rest.lastIndexOf("@");
  if (at > 0) {
    const cred = rest.slice(0, at); rest = rest.slice(at + 1);
    const ci = cred.indexOf(":");
    user = ci >= 0 ? cred.slice(0, ci) : cred;
    pass = ci >= 0 ? cred.slice(ci + 1) : "";
    try { user = decodeURIComponent(user); pass = decodeURIComponent(pass); } catch {}
  }
  const parts = rest.split(":");
  if (parts.length < 2) return null;
  let host, port;
  if (rest.startsWith("[")) {  // IPv6 literal [::1]:8080
    const close = rest.indexOf("]");
    if (close < 0) return null;
    host = rest.slice(1, close);
    port = parseInt(rest.slice(close + 2), 10);
  } else {
    host = parts[0]; port = parseInt(parts[1], 10);
    if (!user && parts.length > 2) { user = parts[2]; pass = parts.slice(3).join(":"); }
  }
  if (!host || !(port >= 1 && port <= 65535)) return null;
  return { type, host, port, user, pass };
}
async function changeIpRequest(rawUrl) {
  const url = (rawUrl || "").trim();
  if (!url) { toast("Enter Change IP URL first", "info"); return; }
  let parsed;
  try { parsed = new URL(url); } catch { toast("Change IP URL is not a valid URL", "error"); return; }
  if (!/^https?:$/.test(parsed.protocol)) {
    toast("Change IP URL must start with http:// or https://", "error");
    return;
  }
  try {
    // no-cors: the provider response is opaque, so success here only
    // means the request left the browser — never claim the IP changed.
    await fetch(url, { mode: "no-cors" });
    toast("Change IP request sent — use Test proxy to verify the new exit IP", "info");
  } catch {
    toast("Change IP request failed (network error)", "error");
  }
}
async function pasteProxyInto(prefix) {
  try {
    const parsed = parseProxyText(await navigator.clipboard.readText());
    if (!parsed) { toast("Clipboard doesn't look like a proxy", "info"); return false; }
    if (parsed.type) $(prefix + "type").value = parsed.type;
    else if (!$(prefix + "type").value) $(prefix + "type").value = "http";
    $(prefix + "host").value = parsed.host;
    $(prefix + "port").value = parsed.port;
    $(prefix + "user").value = parsed.user;
    $(prefix + "pass").value = parsed.pass;
    toast("Proxy pasted", "success");
    return true;
  } catch { toast("Clipboard read failed", "error"); return false; }
}
// Merge clipboard cookies into a cookie field: existing JSON array
// (or empty) + clipboard JSON array / name=value lines, deduped by
// name+domain, written back as JSON. Never discards existing text
// it cannot parse.
async function mergeCookiesInto(fieldId) {
  const el = $(fieldId);
  let clip = "";
  try { clip = (await navigator.clipboard.readText()).trim(); }
  catch { el.focus(); toast("Clipboard read failed — paste cookies, then Merge", "info"); return; }
  if (!clip) { el.focus(); toast("Copy cookies first, then Merge", "info"); return; }
  const parseCookies = (text) => {
    const t = (text || "").trim();
    if (!t) return [];
    try {
      const arr = JSON.parse(t);
      if (Array.isArray(arr)) return arr.filter(c => c && c.name);
    } catch {}
    return t.split(/[\n;]+/).map(x => x.trim()).filter(Boolean)
      .map(pair => { const i = pair.indexOf("=");
        return i > 0 ? { name: pair.slice(0, i).trim(),
                         value: pair.slice(i + 1).trim() } : null; })
      .filter(Boolean);
  };
  const existingRaw = el.value.trim();
  const existing = parseCookies(existingRaw);
  if (existingRaw && existing.length === 0) {
    toast("Existing cookie text isn't parseable — fix it before merging", "error");
    return;
  }
  const incoming = parseCookies(clip);
  if (!incoming.length) { toast("Clipboard has no cookies to merge", "info"); return; }
  const byKey = new Map(existing.map(c => [`${c.name}|${c.domain || ""}`, c]));
  for (const c of incoming) byKey.set(`${c.name}|${c.domain || ""}`, c);
  el.value = JSON.stringify([...byKey.values()], null, 1);
  toast(`Merged ${incoming.length} cookie(s); ${byKey.size} total`, "success");
}
async function testSavedProxyUI(selectId, resultId) {
  const resEl = $(resultId); const name = $(selectId).value;
  if (!name) { resEl.textContent = "Select a proxy first."; resEl.style.color = "#ff453a"; return; }
  resEl.textContent = "Testing…"; resEl.style.color = "var(--dim)";
  try {
    const r = await api.testProxy(name);
    resEl.textContent = r.ok
      ? `✓ OK${r.latency_ms != null ? ` (${r.latency_ms}ms)` : ""}` + (r.exit_ip ? ` · ${r.exit_ip}` : "")
      : "✗ Failed" + (r.error ? `: ${r.error}` : "");
    resEl.style.color = r.ok ? "#30d158" : "#ff453a";
  } catch (err) { resEl.textContent = "Error: " + (err.message || err); resEl.style.color = "#ff453a"; }
}
function renderPlatformChip(selectId, listId) {
  const sel = $(selectId), list = $(listId);
  if (!sel || !list) return;
  list.innerHTML = "";
  if (sel.value && PLATFORM_NAMES[sel.value]) {
    const chip = document.createElement("span");
    chip.className = "ps-platform-chip";
    chip.innerHTML = `${esc(PLATFORM_NAMES[sel.value])} <button type="button" title="Remove">×</button>`;
    chip.querySelector("button").addEventListener("click", () => {
      sel.value = ""; renderPlatformChip(selectId, listId);
    });
    list.appendChild(chip);
  }
}

/* ---------------- Full-page New Profile ---------------- */
function showView(name) {
  window.__currentView = name;
  $("view-profiles").hidden = name !== "profiles";
  $("view-analytics").hidden = name !== "analytics";
  $("view-scraper").hidden = name !== "scraper";
  $("view-new-profile").hidden = name !== "new-profile";
  // Update sidebar active state.
  document.querySelectorAll(".ps-navitem").forEach(el =>
    el.classList.remove("active"));
  const navMap = { "profiles": "nav-profiles", "analytics": "nav-analytics", "scraper": "nav-scraper", "new-profile": null };
  const nav = navMap[name] ? $(navMap[name]) : null;
  if (nav) nav.classList.add("active");
  if (name === "new-profile")
    window.__npInitPromise = initNewProfilePage();
  if (name === "analytics") renderAnalytics();
  if (name === "scraper") scraperLoadStats();
  window.scrollTo(0, 0);
}

async function initNewProfilePage() {
  // Fresh form every open: never carry a previous attempt's name,
  // cookie or proxy password into a new profile.
  const _form = $("form-new-page");
  if (_form) _form.reset();
  // L2: reopen on General, not wherever the last visit left the tabs
  // (the name field lives on General).
  document.querySelectorAll("#new-tabs .ps-tab").forEach(x =>
    x.classList.toggle("active", x.dataset.tab === "general"));
  document.querySelectorAll("#view-new-profile .ps-tabpane").forEach(pn =>
    pn.classList.toggle("active", pn.dataset.pane === "general"));
  document.querySelectorAll("#view-new-profile .ps-pill").forEach(pl =>
    pl.classList.remove("active"));
  const _defPill = (gid, val) => document.querySelectorAll(
    `#${gid} .ps-pill`).forEach(pl =>
      pl.classList.toggle("active", pl.dataset.val === val));
  _defPill("np-browser", "camoufox"); _defPill("np-os", "windows");
  window.__npUaAuto = true;  // UA auto-generated until user types
  _defPill("np-webrtc", "proxy"); _defPill("np-timezone", "ip");
  _defPill("np-loc-mode", "ip"); _defPill("np-lang-mode", "ip");
  _defPill("np-displang-mode", "based"); _defPill("np-screen-mode", "predefined");
  _defPill("np-fonts-mode", "default"); _defPill("np-webgl-mode", "custom");
  _defPill("np-webgpu-mode", "based"); _defPill("np-sync-mode", "global");
  _defPill("np-bsettings-mode", "global");
  document.querySelectorAll("#np-proxy-mode .ps-seg-btn").forEach(b =>
    b.classList.toggle("active", b.dataset.val === "custom"));
  $("np-proxy-saved").hidden = true; $("np-proxy-custom").hidden = false;
  const _tog = (id, on) => { const el = $(id); if (el) {
    el.classList.toggle("on", on); el.setAttribute("aria-checked", on); } };
  _tog("np-rand-fp", false); _tog("np-restore-tabs", true);
  _tog("np-hw-accel", true);
  document.querySelectorAll("#view-new-profile .ps-toggle[data-val]").forEach(t => {
    const on = ["canvas", "audio", "mediadevice", "clientrects", "speech"]
      .includes(t.dataset.val);
    t.classList.toggle("on", on); t.setAttribute("aria-checked", on);
  });
  for (const id of ["np-tz", "np-locale", "np-loc-custom",
                    "np-display-locale", "np-fonts", "np-screen-custom",
                    "np-fp-advanced"]) if ($(id)) $(id).hidden = true;
  if ($("np-screen-preset")) $("np-screen-preset").hidden = false;
  if ($("np-px-result")) $("np-px-result").textContent = "";
  if ($("np-px-result-saved")) $("np-px-result-saved").textContent = "";
  if ($("np-name-count")) $("np-name-count").textContent = "0 / 100";
  if ($("np-remark-count")) $("np-remark-count").textContent = "0 / 2000";
  if ($("np-fp-more")) $("np-fp-more").textContent = "Show more ∨";
  // Generation + snapshot: async preference/UA fills below must not
  // overwrite anything the user already changed, nor a newer open.
  const _npGen = (window.__npGen = (window.__npGen || 0) + 1);
  const _npSnap = {
    os: pillVal("np-os"), browser: pillVal("np-browser"),
    timezone: pillVal("np-timezone"), lang: pillVal("np-lang-mode"),
    ua: $("np-ua") ? $("np-ua").value : "",
    tabs: $("np-tabs") ? $("np-tabs").value : "",
  };
  renderPlatformChip("np-platform-acct", "np-platform-list");
  // Populate group + proxy dropdowns.
  const gsel = $("np-group");
  gsel.innerHTML = `<option value="">Ungrouped</option>` +
    state.groups.map(g => `<option value="${esc(g.name)}">${esc(g.name)}</option>`).join("");
  loadProxyOptions("np-proxy");
  // M2: attach pill/seg/toggle/counter handlers SYNCHRONOUSLY,
  // before any await — clicks during the prefs fetch used to be
  // silently ignored (dead controls for up to the 20s timeout).
  // Pills: single-select.
  document.querySelectorAll("#view-new-profile .ps-pills").forEach(group => {
    group.querySelectorAll(".ps-pill").forEach(pill => {
      pill.onclick = () => {
        group.querySelectorAll(".ps-pill").forEach(p =>
          p.classList.remove("active"));
        pill.classList.add("active");
        if (group.id === "np-timezone" && $("np-tz"))
          $("np-tz").hidden = pill.dataset.val !== "custom";
        if (group.id === "np-lang-mode" && $("np-locale"))
          $("np-locale").hidden = pill.dataset.val !== "custom";
        if (group.id === "np-screen-mode") {
          if ($("np-screen-custom"))
            $("np-screen-custom").hidden = pill.dataset.val !== "custom";
          if ($("np-screen-preset"))
            $("np-screen-preset").hidden = pill.dataset.val !== "predefined";
        }
        if (group.id === "np-loc-mode" && $("np-loc-custom"))
          $("np-loc-custom").hidden = pill.dataset.val !== "custom";
        if (group.id === "np-displang-mode" && $("np-display-locale"))
          $("np-display-locale").hidden = pill.dataset.val !== "custom";
        if (group.id === "np-fonts-mode" && $("np-fonts"))
          $("np-fonts").hidden = pill.dataset.val !== "custom";
        if ((group.id === "np-os" || group.id === "np-browser")
            && window.__npUaAuto !== false) {
          // Auto UA must follow OS/engine: switching the pill used
          // to leave a Linux UA on a Windows persona.
          const os = pillVal("np-os") || "windows";
          const browser = pillVal("np-browser") === "patchright"
            ? "chrome" : "firefox";
          npUaRequest(os, browser).then(r => {
            if (r && window.__npUaAuto !== false
                && (pillVal("np-os") || "windows") === os) {
              $("np-ua").value = r.user_agent;
              renderNewOverview();
            }
          }).catch(() => {});
        }
        renderNewOverview();
      };
    });
  });
  // Segmented: single-select.
  document.querySelectorAll("#view-new-profile .ps-seg").forEach(group => {
    group.querySelectorAll(".ps-seg-btn").forEach(btn => {
      btn.onclick = () => {
        group.querySelectorAll(".ps-seg-btn").forEach(b =>
          b.classList.remove("active"));
        btn.classList.add("active");
        if (group.id === "np-proxy-mode") {
          const saved = btn.dataset.val === "saved";
          if ($("np-proxy-saved")) $("np-proxy-saved").hidden = !saved;
          if ($("np-proxy-custom")) $("np-proxy-custom").hidden = saved;
        }
        renderNewOverview();
      };
    });
  });
  // Toggles.
  document.querySelectorAll("#view-new-profile .ps-toggle").forEach(t => {
    t.onclick = () => {
      t.classList.toggle("on");
      t.setAttribute("aria-checked", t.classList.contains("on"));
      renderNewOverview();
    };
  });
  // Char counters.
  $("np-name").oninput = () => {
    $("np-name-count").textContent = `${$("np-name").value.length} / 100`;
  };
  if ($("np-ua")) $("np-ua").oninput = () => { window.__npUaAuto = false; };
  $("np-remark").oninput = () => {
    $("np-remark-count").textContent = `${$("np-remark").value.length} / 2000`;
  };
  // Apply global preference defaults (best-effort).
  try {
    const pdata = await api.getPreferences();
    if (_npGen !== window.__npGen) return;  // a newer open owns the form
    const p = pdata.preferences || {};
    const setPillVal = (gid, val) => {
      const g = document.getElementById(gid);
      if (!g || !val) return;
      g.querySelectorAll(".ps-pill").forEach(pl => {
        pl.classList.toggle("active", pl.dataset.val === val);
      });
    };
    if (pillVal("np-os") === _npSnap.os) setPillVal("np-os", p.default_os);
    if (pillVal("np-browser") === _npSnap.browser)
      setPillVal("np-browser", p.default_engine);
    if (pillVal("np-timezone") === _npSnap.timezone)
      setPillVal("np-timezone", p.default_timezone_mode);
    if ($("np-tz")) $("np-tz").hidden =
      pillVal("np-timezone") !== "custom";
    if (p.default_language_mode && pillVal("np-lang-mode") === _npSnap.lang)
      setPillVal("np-lang-mode", p.default_language_mode);
    if ($("np-locale")) $("np-locale").hidden =
      pillVal("np-lang-mode") !== "custom";
    window.__npDefaultLanguageMode = p.default_language_mode || null;
    if (p.default_dns_mode && $("np-dns-mode"))
      $("np-dns-mode").value = p.default_dns_mode;
    // Default startup URLs are stored ";" separated; the New Profile
    // tabs field (#np-tabs) holds one URL per line — the exact format
    // the submit path splits on. Prefill only when the field is empty.
    if (p.default_startup_urls && $("np-tabs")
        && $("np-tabs").value === _npSnap.tabs && !$("np-tabs").value.trim())
      $("np-tabs").value = p.default_startup_urls.replace(/;/g, "\n");
  } catch { /* non-fatal */ }
  // Auto-generate a random UA on page open (AdsPower shows a default UA).
  if (!$("np-ua").value && _npGen === window.__npGen) {
    try {
      const _os = pillVal("np-os") || "windows";
      const r = await npUaRequest(_os,
        pillVal("np-browser") === "patchright" ? "chrome" : "firefox");
      // Only fill if still empty and this open is still current —
      // never overwrite a UA the user typed meanwhile.
      if (r && _npGen === window.__npGen && !$("np-ua").value
          && (pillVal("np-os") || "windows") === _os)
        $("np-ua").value = r.user_agent;
    } catch (e) { /* leave empty on failure */ }
  }
  renderNewOverview();
}

function numOrNull(v) {
  const t = String(v == null ? "" : v).trim();
  if (t === "") return null;
  const n = parseFloat(t);
  return Number.isFinite(n) ? n : null;  // 0 is a real coordinate
}
function pillVal(id) {
  const el = document.querySelector(`#${id} .ps-pill.active`);
  return el ? el.dataset.val : null;
}

function renderNewOverview() {
  const modeLabel = (v, labels) => labels[v] || v || "—";
  const toggleState = (val) => {
    const el = document.querySelector(`#view-new-profile .ps-toggle[data-val="${val}"]`);
    return el?.classList.contains("on") ? "Noise" : "Real";
  };
  const notApplied = "Not applied";
  const rows = [
    ["Browser", pillVal("np-browser") === "patchright" ? "Chromium" : "Firefox (Camoufox)"],
    ["OS", pillVal("np-os") || "—"],
    ["User-Agent", ($("np-ua")?.value || "Auto").slice(0, 35) + (($("np-ua")?.value?.length > 35) ? "…" : "")],
    ["WebRTC", modeLabel(pillVal("np-webrtc"), {forward: "Forward via proxy", replace: "Replace with proxy IP", real: "Real (can leak)", disabled: "Disabled", proxy: "Proxy UDP only"})],
    ["Display language", pillVal("np-displang-mode") === "custom"
      ? ($("np-display-locale")?.value || "Custom")
      : modeLabel(pillVal("np-displang-mode"),
          {based: "Based on Language", real: "Real"})],
    ["Fonts", pillVal("np-fonts-mode") === "custom"
      ? (($("np-fonts")?.value || "").split("\n").map(x => x.trim()).filter(Boolean).length
          ? `Custom (${($("np-fonts").value.split("\n").map(x => x.trim()).filter(Boolean).length)} fonts)`
          : "Custom (empty — will be rejected)")
      : "Default"],
    ["WebGPU", modeLabel(pillVal("np-webgpu-mode"),
      {based: "Based on WebGL", real: "Real", disabled: "Disabled"})],
    ["Restore tabs", $("np-restore-tabs")?.classList.contains("on") ? "On" : "Off"],
    ["Hardware acceleration", $("np-hw-accel")?.classList.contains("on") ? "On" : "Off"],
    ["Timezone", pillVal("np-timezone") === "ip" ? "Based on IP"
      : pillVal("np-timezone") === "custom" ? ($("np-tz")?.value.trim() || "Custom (empty)")
      : modeLabel(pillVal("np-timezone"), {real: "Real (host zone)"})],
    ["Location", pillVal("np-loc-mode") === "ip" ? "Based on IP"
      : pillVal("np-loc-mode") === "custom"
        ? `${$("np-lat")?.value || "?"}, ${$("np-lng")?.value || "?"}`
        : modeLabel(pillVal("np-loc-mode"), {block: "Block"})],
    ["Language", pillVal("np-lang-mode") === "ip" ? "Based on IP"
      : pillVal("np-lang-mode") === "custom" ? ($("np-locale")?.value.trim() || "Custom (empty)")
      : (pillVal("np-lang-mode") || "—")],
    ["Screen", pillVal("np-screen-mode") === "custom"
      ? `${$("np-sw")?.value || "?"}×${$("np-sh")?.value || "?"}`
      : ($("np-screen-preset")?.value === "ua" ? "Based on User-Agent"
         : ($("np-screen-preset")?.value || "—").replace("x", "×"))],
    ["WebGL", $("np-webgl-renderer")?.value || pillVal("np-webgl-mode") || "—"],
    ["Canvas", toggleState("canvas")],
    ["WebGL Image", toggleState("webgl")],
    ["AudioContext", toggleState("audio")],
    ["Media device", notApplied],
    ["ClientRects", notApplied],
    ["SpeechVoices", pillVal("np-browser") === "patchright"
      ? notApplied : "Pin-driven voices"],
    ["Proxy", (() => {
      const mode = document.querySelector("#np-proxy-mode .ps-seg-btn.active")?.dataset.val;
      if (mode === "saved")
        return $("np-proxy").selectedOptions[0]?.textContent || "Direct";
      const t = $("np-proxy-type").value;
      return t ? `${t} ${$("np-proxy-host").value || "?"}:${$("np-proxy-port").value || "?"}` : "Direct";
    })()],
  ];
  setHtml("np-overview", rows.map(([k, v]) =>
    `<div class="ps-ov-row"><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span></div>`).join(""));
}

document.addEventListener("input", (e) => {
  if (e.target.closest && e.target.closest("#view-new-profile"))
    renderNewOverview();
});
document.addEventListener("change", (e) => {
  if (e.target.closest && e.target.closest("#view-new-profile"))
    renderNewOverview();
});

// New-profile page tabs.
document.querySelectorAll("#new-tabs .ps-tab").forEach(t => {
  t.addEventListener("click", () => {
    document.querySelectorAll("#new-tabs .ps-tab").forEach(x =>
      x.classList.toggle("active", x === t));
    document.querySelectorAll("#view-new-profile .ps-tabpane").forEach(pn =>
      pn.classList.toggle("active", pn.dataset.pane === t.dataset.tab));
  });
});

if ($("np-cancel")) $("np-cancel").addEventListener("click", () => showView("profiles"));
if ($("np-new-fp")) $("np-new-fp").addEventListener("click", async () => {
  // Regenerate the visible UA now; the rest of the fingerprint is
  // generated fresh on creation (and the UA below is what is sent).
  try {
    const os = pillVal("np-os") || "windows";
    const browser = pillVal("np-browser") === "patchright" ? "chrome" : "firefox";
    const r = await npUaRequest(os, browser);
    if (!r || (pillVal("np-os") || "windows") !== os) return;
    $("np-ua").value = r.user_agent;
    window.__npUaAuto = true;
    renderNewOverview();
    toast("New fingerprint UA generated", "success");
  } catch (err) {
    toast("Failed: " + (err.message || err), "error");
  }
});
// Shuffle: new random UA on every click (AdsPower-style).
if ($("np-ua-shuffle")) $("np-ua-shuffle").addEventListener("click", async () => {
  const os = pillVal("np-os") || "windows";
  const browser = pillVal("np-browser") === "patchright" ? "chrome" : "firefox";
  try {
    const r = await npUaRequest(os, browser);
    if (!r || (pillVal("np-os") || "windows") !== os) return;
    $("np-ua").value = r.user_agent;
    window.__npUaAuto = true;
    renderNewOverview();
    toast("New User-Agent generated", "success");
  } catch (err) {
    toast("Failed: " + (err.message || err), "error");
  }
});


/* Create-profile restored controls (proxy test/paste, tags, platform) */
if ($("np-px-test")) $("np-px-test").addEventListener("click", async () => {
  const resEl = $("np-px-result");
  const saved = !$("np-proxy-saved").hidden;
  resEl.textContent = "Testing…"; resEl.style.color = "var(--dim)";
  try {
    let r;
    if (saved) {
      const name = $("np-proxy").value;
      if (!name) { resEl.textContent = "Select a proxy first."; resEl.style.color = "#ff453a"; return; }
      r = await api.testProxy(name);
    } else {
      const host = $("np-proxy-host").value.trim();
      const port = parseInt($("np-proxy-port").value, 10);
      if (!host || !port) { resEl.textContent = "Enter host and port first."; resEl.style.color = "#ff453a"; return; }
      r = await api.testCustomProxy($("np-proxy-type").value || "http", host, port,
        $("np-proxy-user").value.trim(), $("np-proxy-pass").value);
      if (r.detected_type) $("np-proxy-type").value = r.detected_type;
    }
    if (r.ok) {
      resEl.textContent = `✓ OK${r.latency_ms != null ? ` (${r.latency_ms}ms)` : ""}` +
        (r.exit_ip ? ` · ${r.exit_ip}` : "") +
        (r.detected_type ? ` · type fixed to ${String(r.detected_type).toUpperCase()}` : "");
      resEl.style.color = "#30d158";
    } else {
      resEl.textContent = "✗ Failed" + (r.error ? `: ${r.error}` : "");
      resEl.style.color = "#ff453a";
    }
  } catch (err) { resEl.textContent = "Error: " + (err.message || err); resEl.style.color = "#ff453a"; }
});
if ($("np-px-paste")) $("np-px-paste").addEventListener("click", async () => {
  if (await pasteProxyInto("np-proxy-")) renderNewOverview();
});
if ($("np-px-test-saved")) $("np-px-test-saved").addEventListener("click", () => testSavedProxyUI("np-proxy", "np-px-result-saved"));
if ($("np-px-refresh-url")) $("np-px-refresh-url").addEventListener("click", () =>
  changeIpRequest($("np-px-changeurl").value));
if ($("np-tags-btn")) $("np-tags-btn").addEventListener("click", () => {
  $("np-tags").scrollIntoView({ block: "center" }); $("np-tags").focus();
});
if ($("np-merge-cookie")) $("np-merge-cookie").addEventListener("click", () =>
  mergeCookiesInto("np-cookie"));
if ($("np-add-platform")) $("np-add-platform").addEventListener("click", () => {
  $("np-platform-acct").scrollIntoView({ block: "center" });
  $("np-platform-acct").focus();
});
if ($("np-platform-acct")) $("np-platform-acct").addEventListener("change", () =>
  renderPlatformChip("np-platform-acct", "np-platform-list"));
if ($("np-fp-more")) $("np-fp-more").addEventListener("click", () => {
  const adv = $("np-fp-advanced"); adv.hidden = !adv.hidden;
  $("np-fp-more").textContent = adv.hidden ? "Show more ∨" : "Show less ∧";
});
if ($("np-renderer-shuffle")) $("np-renderer-shuffle").addEventListener("click", () => {
  const pool = [
    ["Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"],
    ["Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)"],
    ["Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)"],
    ["Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"],
  ];
  const [vendor, renderer] = pool[Math.floor(Math.random() * pool.length)];
  $("np-webgl-vendor").value = vendor;
  $("np-webgl-renderer").value = renderer;
  renderNewOverview();
});

if ($("form-new-page")) $("form-new-page").addEventListener("submit", async (e) => {
  e.preventDefault();
  // M2: submitting before init settles used hard defaults and
  // ignored saved preference defaults that had not landed yet.
  if (window.__npInitPromise) {
    try { await window.__npInitPromise; } catch { /* prefs best-effort */ }
  }
  const nameEl = $("np-name");
  if (!nameEl.value.trim()) {
    // Name lives on the General pane — bring it into view before marking.
    document.querySelectorAll("#new-tabs .ps-tab").forEach(x =>
      x.classList.toggle("active", x.dataset.tab === "general"));
    document.querySelectorAll("#view-new-profile .ps-tabpane").forEach(pn =>
      pn.classList.toggle("active", pn.dataset.pane === "general"));
    markInvalid(nameEl, "Profile name is required.");
    return;
  }
  const name = nameEl.value.trim();
  if (["android", "ios"].includes(pillVal("np-os"))) {
    toast("Android/iOS profiles are not supported yet — choose Windows, macOS or Linux", "error");
    return;
  }
  const toggleOn = (val) => {
    const el = document.querySelector(`#view-new-profile .ps-toggle[data-val="${val}"]`);
    return el ? el.classList.contains("on") : false;
  };
  // Custom-mode blanks are errors, never silent fallbacks (M11).
  if (pillVal("np-timezone") === "custom" && !$("np-tz").value.trim()) {
    toast("Custom timezone is empty — enter one or choose Based on IP", "error"); return;
  }
  if (pillVal("np-lang-mode") === "custom" && !$("np-locale").value.trim()) {
    toast("Custom language is empty — enter a locale or choose Based on IP", "error"); return;
  }
  if (pillVal("np-displang-mode") === "custom" && !$("np-display-locale").value.trim()) {
    toast("Custom display language is empty", "error"); return;
  }
  if (pillVal("np-fonts-mode") === "custom"
      && !$("np-fonts").value.split("\n").map(x => x.trim()).filter(Boolean).length) {
    toast("Custom fonts list is empty — add fonts or choose Default", "error"); return;
  }
  if (pillVal("np-loc-mode") === "custom") {
    const la = numOrNull($("np-lat").value), lo = numOrNull($("np-lng").value);
    if (la === null || lo === null || la < -90 || la > 90 || lo < -180 || lo > 180) {
      toast("Custom location needs valid latitude (-90..90) and longitude (-180..180)", "error");
      return;
    }
  }
  if (pillVal("np-screen-mode") === "custom") {
    const w = parseInt($("np-sw").value, 10), h = parseInt($("np-sh").value, 10);
    if (!(w > 0) || !(h > 0)) {
      toast("Custom screen needs width and height", "error"); return;
    }
  }
  const payload = {
    name,
    os: pillVal("np-os") || "windows",
    engine: pillVal("np-browser") === "patchright" ? "patchright" : "camoufox",
    user_agent: $("np-ua").value.trim() || null,
    group_name: $("np-group").value || null,
    // Remark is the remark column — it used to become client_tag,
    // creating a sidebar folder per remark (Phase 1 / E2).
    remark: $("np-remark").value.trim() || null,
    cookie_json: $("np-cookie").value.trim() || null,
    platform_acct: $("np-platform-acct").value || null,
    webrtc_mode: pillVal("np-webrtc") || null,
    timezone_mode: pillVal("np-timezone") || null,
    timezone: pillVal("np-timezone") === "custom" ? ($("np-tz").value.trim() || null) : null,
    location_mode: pillVal("np-loc-mode") || null,
    location_perm: document.querySelector('input[name="np-loc-perm"]:checked')?.value || null,
    language_mode: pillVal("np-lang-mode") || window.__npDefaultLanguageMode || null,
    locale: pillVal("np-lang-mode") === "custom" ? ($("np-locale").value.trim() || null) : null,
    display_lang_mode: pillVal("np-displang-mode") || null,
    screen_mode: pillVal("np-screen-mode") || null,
    fonts_mode: pillVal("np-fonts-mode") || null,
    webgl_mode: pillVal("np-webgl-mode") || null,
    // Vendor only with a renderer: the dropdown default alone
    // paired an Intel Chrome-form vendor with a generated NVIDIA
    // renderer on Firefox profiles.
    webgl_vendor: $("np-webgl-renderer").value.trim()
      ? ($("np-webgl-vendor").value || null) : null,
    webgl_renderer: $("np-webgl-renderer").value.trim() || null,
    webgpu_mode: pillVal("np-webgpu-mode") || null,
    platform: $("np-platform").value.trim() || null,
    hardware_concurrency: parseInt($("np-hw").value, 10) || null,
    device_memory: parseInt($("np-mem").value, 10) || null,
    noise_canvas: toggleOn("canvas"),
    noise_webgl: toggleOn("webgl"),
    noise_audio: toggleOn("audio"),
    noise_mediadevice: toggleOn("mediadevice"),
    noise_clientrects: toggleOn("clientrects"),
    noise_speech: toggleOn("speech"),
    ext_mode: $("np-ext").value || "team",
    sync_mode: pillVal("np-sync-mode") || null,
    bsettings_mode: pillVal("np-bsettings-mode") || null,
    humanize: $("np-humanize").value === "" ? null
      : $("np-humanize").value === "1",
    dns_mode: $("np-dns-mode").value || "auto",
    restore_tabs: $("np-restore-tabs").classList.contains("on"),
    hardware_acceleration: $("np-hw-accel").classList.contains("on"),
    display_locale: pillVal("np-displang-mode") === "custom"
      ? ($("np-display-locale").value.trim() || null) : null,
    fonts: pillVal("np-fonts-mode") === "custom"
      ? $("np-fonts").value.split("\n").map(x => x.trim()).filter(Boolean)
      : null,
    latitude: pillVal("np-loc-mode") === "custom"
      ? numOrNull($("np-lat").value) : null,
    longitude: pillVal("np-loc-mode") === "custom"
      ? numOrNull($("np-lng").value) : null,
    random_fingerprint: $("np-rand-fp").classList.contains("on"),
  };
  if (pillVal("np-screen-mode") === "custom") {
    payload.screen_width = parseInt($("np-sw").value, 10) || null;
    payload.screen_height = parseInt($("np-sh").value, 10) || null;
  } else {
    const m = /^([0-9]+)x([0-9]+)$/.exec($("np-screen-preset").value || "");
    if (m) { payload.screen_width = +m[1]; payload.screen_height = +m[2]; }
  }
  const tags = $("np-tags").value.split(",").map(s => s.trim()).filter(Boolean);
  if (tags.length) payload.tags = tags;
  // Proxy: saved mode attaches the saved proxy; custom mode needs
  // type+host+port (a half-filled custom proxy is an error, never a
  // silent direct/saved fallback).
  const proxyMode = document.querySelector("#np-proxy-mode .ps-seg-btn.active")?.dataset.val;
  if (proxyMode === "saved") {
    payload.proxy_name = $("np-proxy").value || null;
  } else {
    const ptype = $("np-proxy-type").value;
    const _pxFilled = $("np-proxy-host").value.trim()
      || $("np-proxy-port").value.trim() || $("np-proxy-user").value.trim();
    if (!ptype && _pxFilled) {
      // Host/port typed but type left "No Proxy": never silently
      // create a direct profile the user thinks is proxied.
      toast("Proxy host/port filled but type is \"No Proxy\" — pick a proxy type, or clear the host/port for a direct profile", "error");
      markInvalid($("np-proxy-type"));
      return;
    }
    if (ptype) {
      const host = $("np-proxy-host").value.trim();
      const port = parseInt($("np-proxy-port").value, 10);
      if (!host || !(port >= 1 && port <= 65535)) {
        toast("Custom proxy needs host and port", "error");
        return;
      }
      payload.custom_proxy = {
        type: ptype, host, port,
        username: $("np-proxy-user").value.trim() || null,
        ip_checker: $("np-px-ipchecker").value || null,
        change_ip_url: $("np-px-changeurl").value.trim() || null,
        save_name: $("np-px-name").value.trim() || null,
        password: $("np-proxy-pass").value || null,
      };
    }
  }
  const tabs = $("np-tabs").value.split("\n").map(s => s.trim()).filter(Boolean);
  if (tabs.length) payload.startup_urls = tabs;
  if (window.__creatingProfile) return;
  window.__creatingProfile = true;
  const _submitBtn = e.target.querySelector('[type="submit"]');
  if (_submitBtn) _submitBtn.disabled = true;
  try {
    try {
      await api.createProfile(payload);
    } catch (err) {
      // Trashed name: plain create refuses (trash untouched).
      // Purge+recreate only after this explicit confirm.
      if (!/is in trash/.test(String(err.message || err))
          || payload.copy_from) throw err;
      if (!(await psConfirm({
        title: `Profile "${name}" is in Trash`,
        body: "Permanently delete the trashed profile (its session, cookies and logins) and create a fresh profile with this name? This cannot be undone. Cancel keeps the trashed profile restorable.",
        confirmLabel: "Permanently delete & create", danger: true,
      }))) throw err;
      payload.purge_trashed = true;
      await api.createProfile(payload);
    }
    toast(`Profile "${name}" created`, "success");
    showView("profiles");
    await refreshProfiles();
  } catch (err) {
    toast("Create failed: " + (err.message || err), "error");
  } finally {
    window.__creatingProfile = false;
    if (_submitBtn) _submitBtn.disabled = false;
  }
});
async function renderExtensionsList(profileName) {
  const wrap = $("edit-extensions-list");
  let exts = [];
  try { exts = await api.listExtensions(profileName); }
  catch (e) {
    wrap.innerHTML = `<div class="ps-empty">Failed to load extensions.</div>`;
    return;
  }
  if (exts.length === 0) {
    wrap.innerHTML = `<div class="ps-empty">No extensions installed for this profile.</div>`;
    return;
  }
  wrap.innerHTML = exts.map(x => `
    <div class="ps-group-row">
      <span class="ps-tag${x.enabled ? "" : " none"}">${x.enabled ? "ON" : "OFF"}</span>
      <span class="ps-mono">${esc(x.name)}</span>
      <span class="dim">${esc(x.filename)}</span>
      <span style="flex:1"></span>
      <button class="ps-btn ghost sm" data-ext-toggle="${esc(x.name)}" data-enabled="${x.enabled ? 0 : 1}">${x.enabled ? "Disable" : "Enable"}</button>
      <button class="ps-btn danger sm" data-ext-del="${esc(x.name)}">Remove</button>
    </div>`).join("");
  wrap.querySelectorAll("[data-ext-toggle]").forEach(btn => {
    btn.addEventListener("click", async () => {
      try {
        await api.toggleExtension(profileName, btn.dataset.extToggle,
          btn.dataset.enabled === "1");
        renderExtensionsList(profileName);
      } catch (e) { toast("Toggle failed: " + (e.message || e), "error"); }
    });
  });
  wrap.querySelectorAll("[data-ext-del]").forEach(btn => {
    btn.addEventListener("click", async () => {
      if (!(await psConfirm({
        title: `Remove extension "${btn.dataset.extDel}"?`,
        body: "The extension will be removed from this profile. This cannot be undone.",
        confirmLabel: "Remove", danger: true,
      }))) return;
      try {
        await api.deleteExtension(profileName, btn.dataset.extDel);
        toast("Extension removed", "success");
        renderExtensionsList(profileName);
      } catch (e) { toast("Remove failed: " + (e.message || e), "error"); }
    });
  });
}

async function onExtensionUpload(e) {
  if (e) e.preventDefault();
  const profileName = $("edit-name").value;
  const fileInput = $("ext-file");
  if (!fileInput.files.length) { toast("Choose a file first", "error"); return; }
  try {
    await api.uploadExtension(profileName, fileInput.files[0]);
    toast("Extension uploaded", "success");
    fileInput.value = "";
    renderExtensionsList(profileName);
  } catch (err) { toast("Upload failed: " + (err.message || err), "error"); }
}

/* ---------------- RPA UI ---------------- */
document.querySelectorAll("#rpa-tabs .ps-tab").forEach(t => {
  t.addEventListener("click", () => {
    document.querySelectorAll("#rpa-tabs .ps-tab").forEach(x =>
      x.classList.toggle("active", x === t));
    document.querySelectorAll("#modal-rpa .ps-tabpane").forEach(pn =>
      pn.classList.toggle("active", pn.dataset.pane === t.dataset.tab));
  });
});

async function renderRpaActivities() {
  const wrap = $("rpa-activities-list");
  if (!wrap) return;
  wrap.innerHTML = `<div class="ps-empty">Loading activities…</div>`;
  try {
    const info = await api.get("/api/rpa/engine");
    const acts = info.activities || [];
    if (!acts.length) {
      wrap.innerHTML = `<div class="ps-empty">Engine unavailable.</div>`;
      return;
    }
    wrap.innerHTML = acts.map(a => `
      <div class="ps-field" style="border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin-bottom:6px">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <strong>⚙️ ${esc(a.name)}</strong>
        </div>
        <p class="ps-hint" style="margin:4px 0 0">${esc(a.desc || "")}</p>
      </div>`).join("");
  } catch (e) {
    wrap.innerHTML = `<div class="ps-empty">Failed: ${esc(e.message || e)}</div>`;
  }
}

function populateRpaRun(selectedId) {
  // Fills only the Run form's recipe select; the shared profile select
  // (#rpa-profile) is owned by rpaProfileOptions() in the Phase 7 block.
  // Returns a promise; selection is applied AFTER options land, so a
  // slow fetch can never overwrite the recipe the user clicked.
  const sel = $("rpa-recipe");
  const keep = selectedId || sel.value;
  sel.innerHTML = `<option value="">Loading…</option>`;
  return api.rpaRecipes().then(recipes => {
    const list = Array.isArray(recipes) ? recipes : Object.values(recipes);
    sel.innerHTML = list.map(r =>
      `<option value="${esc(r.id || r.name)}">${esc(r.name || r.id)}</option>`).join("");
    if (keep && [...sel.options].some(o => o.value === keep)) sel.value = keep;
  }).catch(() => { sel.innerHTML = `<option value="">No recipes</option>`; });
}

/* ---------------- Workflow Builder (AdsPower-style) ---------------- */
let wfSteps = [];
let wfActivities = [];

async function openWorkflowBuilder() {
  const modal = $("modal-workflow");
  if (!modal) { toast("Builder not found", "error"); return; }
  wfSteps = [];
  // Open modal first so user always sees something.
  openModal("modal-workflow");
  const nameInput = $("wf-name");
  if (nameInput) nameInput.value = "";
  const actSel = $("wf-activity-select");
  if (actSel) actSel.innerHTML = `<option value="">Loading…</option>`;
  renderWfSteps();
  // Then load activities.
  try {
    const info = await api.get("/api/rpa/engine");
    wfActivities = info.activities || [];
    if (!wfActivities.length) throw new Error("No activities");
    if (actSel) actSel.innerHTML = `<option value="">Choose activity…</option>` +
      wfActivities.map((a, i) => `<option value="${i}">${esc(a.name)}</option>`).join("");
  } catch (e) {
    if (actSel) actSel.innerHTML = `<option value="">Failed to load</option>`;
    toast("Failed to load activities: " + (e.message || e), "error");
  }
}

function renderWfSteps() {
  const wrap = $("wf-steps");
  if (wfSteps.length === 0) {
    wrap.innerHTML = `<div class="ps-empty">No steps yet. Add activities above.</div>`;
  } else {
    wrap.innerHTML = wfSteps.map((s, i) => `
      <div class="ps-field" style="border:1px solid var(--border);border-radius:8px;padding:10px;margin-bottom:6px">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <strong>${i + 1}. ⚙️ ${esc(s.name)}</strong>
          <button type="button" class="ps-btn ghost sm" data-wf-del="${i}">✕</button>
        </div>
        <div class="ps-wf-params" style="margin-top:8px">
          ${wfParamInputs(s, i)}
        </div>
      </div>`).join("");
    wrap.querySelectorAll("[data-wf-del]").forEach(b =>
      b.addEventListener("click", () => {
        wfSteps.splice(parseInt(b.dataset.wfDel), 1);
        renderWfSteps();
      }));
    // Wire param inputs.
    wrap.querySelectorAll("[data-wf-param]").forEach(inp => {
      inp.addEventListener("input", () => {
        const [idx, key] = inp.dataset.wfParam.split(":");
        wfSteps[parseInt(idx)].params[key] = inp.value;
        updateWfJson();
      });
    });
  }
  updateWfJson();
}

function wfParamInputs(step, idx) {
  // Common params per activity.
  const fields = {
    "Navigate To": ["url"],
    "Click": ["selector"],
    "Input Text": ["selector", "text"],
    "Get Text": ["selector"],
    "Wait For Element": ["selector", "timeout"],
    "Screenshot": ["path"],
    "Execute JavaScript": ["script"],
    "Select Option": ["selector", "value"],
    "Check Checkbox": ["selector"],
    "Upload File": ["selector", "file"],
    "Get Attribute": ["selector", "attribute"],
    "Scroll To": ["selector"],
    "Hover": ["selector"],
    "Press Key": ["key"],
  };
  const keys = fields[step.name] || ["selector"];
  return keys.map(k => `
    <div style="margin-bottom:6px">
      <label class="ps-flabel" style="font-size:11px">${esc(k)}</label>
      <input class="ps-in" data-wf-param="${idx}:${k}" value="${esc(step.params[k] || "")}"
        placeholder="${esc(k)}" style="font-size:13px">
    </div>`).join("");
}

function updateWfJson() {
  // Build steps in bridge format: {type, selector, ...}
  // Map activity names to step types.
  const typeMap = {
    "Navigate To": "goto", "Click": "click", "Input Text": "fill",
    "Get Text": "get_text", "Wait For Element": "wait_for",
    "Screenshot": "screenshot", "Execute JavaScript": "evaluate",
    "Select Option": "select", "Check Checkbox": "check",
    "Upload File": "upload", "Handle Dialog": "dialog",
    "Get Attribute": "get_attribute", "Scroll To": "scroll",
    "Hover": "hover", "Press Key": "press",
  };
  const paramMap = {
    "goto": { url: "url" }, "click": { selector: "selector" },
    "fill": { selector: "selector", text: "value" },
    "get_text": { selector: "selector" },
    "wait_for": { selector: "selector", timeout: "timeout" },
    "screenshot": { path: "path" }, "evaluate": { script: "script" },
    "select": { selector: "selector", value: "value" },
    "check": { selector: "selector" },
    "upload": { selector: "selector", file: "file" },
    "dialog": { action: "action" },
    "get_attribute": { selector: "selector", attribute: "attribute" },
    "scroll": { selector: "selector" }, "hover": { selector: "selector" },
    "press": { key: "key" },
  };
  const recipe = {
    name: $("wf-name").value || "Untitled",
    engine: "rpaforge",
    steps: wfSteps.map(s => {
      const t = typeMap[s.name];
      if (!t) return { type: "unknown", activity: s.name, params: { ...s.params } };
      const pm = paramMap[t] || {};
      const step = { type: t };
      for (const [uiKey, stepKey] of Object.entries(pm)) {
        // Empty params stay visible in the JSON instead of vanishing.
        step[stepKey] = s.params[uiKey] || "";
      }
      return step;
    }),
  };
  $("wf-json").value = JSON.stringify(recipe, null, 2);
}

const WF_KNOWN = ["Navigate To","Click","Input Text","Get Text",
  "Wait For Element","Screenshot","Execute JavaScript","Select Option",
  "Check Checkbox","Upload File","Handle Dialog","Get Attribute",
  "Scroll To","Hover","Press Key"];
function wfProblems() {
  const problems = [];
  const required = { "Navigate To": ["url"], "Click": ["selector"],
    "Input Text": ["selector", "text"], "Get Text": ["selector"],
    "Wait For Element": ["selector"], "Execute JavaScript": ["script"],
    "Select Option": ["selector", "value"], "Check Checkbox": ["selector"],
    "Upload File": ["selector", "file"], "Get Attribute": ["selector", "attribute"],
    "Scroll To": ["selector"], "Hover": ["selector"], "Press Key": ["key"] };
  wfSteps.forEach((st, i) => {
    if (!WF_KNOWN.includes(st.name))
      problems.push(`step ${i + 1}: unknown activity "${st.name}" (no step type mapping)`);
    for (const k of (required[st.name] || []))
      if (!String(st.params[k] || "").trim())
        problems.push(`step ${i + 1} (${st.name}): "${k}" is empty`);
  });
  return problems;
}
let _wfInitDone = false;
function initWorkflowBuilder() {
  if (_wfInitDone) return;
  _wfInitDone = true;
  const newBtn = $("rpa-new-workflow");
  if (newBtn) newBtn.addEventListener("click", openWorkflowBuilder);
  const nameInput = $("wf-name");
  if (nameInput) nameInput.addEventListener("input", updateWfJson);
  
  const addBtn = $("wf-add-step");
  if (addBtn) addBtn.addEventListener("click", () => {
    const sel = $("wf-activity-select");
    const idx = parseInt(sel.value);
    if (isNaN(idx) || !wfActivities[idx]) {
      toast("Choose an activity first", "error");
      return;
    }
    wfSteps.push({ name: wfActivities[idx].name, params: {} });
    renderWfSteps();
    sel.value = "";
  });
  
  const saveBtn = $("wf-save-btn");
  if (saveBtn) saveBtn.addEventListener("click", async () => {
    const name = $("wf-name").value.trim();
    if (!name) { toast("Enter a workflow name", "error"); return; }
    if (wfSteps.length === 0) { toast("Add at least one step", "error"); return; }
    updateWfJson();  // name/params typed since last render must count
    const problems = wfProblems();
    if (problems.length) { toast("Fix first: " + problems.join("; "), "error"); return; }
    try {
      const recipe = JSON.parse($("wf-json").value);
      recipe.name = name;
      await req("POST", "/api/rpa/recipes", JSON.stringify(recipe));
      toast(`Workflow "${name}" saved.`, "success");
      closeModal($("modal-workflow"));
      api.rpaRecipes().then(renderRpaRecipes);
    } catch (e) {
      toast(`Save failed: ${e.message || e}`, "error");
    }
  });
  
  const expBtn = $("wf-export-btn");
  if (expBtn) expBtn.addEventListener("click", () => {
    updateWfJson();
    const problems = wfProblems();
    if (problems.length) { toast("Fix first: " + problems.join("; "), "error"); return; }
    const blob = new Blob([$("wf-json").value], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = ($("wf-name").value || "workflow") + ".json";
    a.click();
    toast("Workflow exported.", "success");
  });
  
  // Import JSON.
  const impBtn = $("rpa-import-btn");
  const impFile = $("rpa-import-file");
  if (impBtn && impFile) {
    impBtn.addEventListener("click", () => impFile.click());
    impFile.addEventListener("change", async () => {
      const f = impFile.files[0];
      if (!f) return;
      try {
        const text = await f.text();
        const recipe = JSON.parse(text);
        if (!recipe.name || !(Array.isArray(recipe.steps) || Array.isArray(recipe.flow))) {
          throw new Error("Invalid workflow JSON (needs name + steps or flow)");
        }
        await req("POST", "/api/rpa/recipes", JSON.stringify(recipe));
        toast(`Workflow "${recipe.name}" imported.`, "success");
        api.rpaRecipes().then(renderRpaRecipes);
      } catch (e) {
        toast(`Import failed: ${e.message || e}`, "error");
      }
      impFile.value = "";
    });
  }
}

async function onRpaRun(e) {
  e.preventDefault();
  const recipe = $("rpa-recipe").value;
  const profile = $("rpa-profile").value;
  if (!recipe || !profile) { toast("Pick a recipe and profile", "error"); return; }
  try {
    // Server contract (RpaRunBody): {recipe_id, profile_name, data_path?, headless?}.
    const r = await api.rpaRun({ recipe_id: recipe, profile_name: profile,
      data_path: $("rpa-data").value.trim() || null,
      headless: $("rpa-headless").value === "1" });
    toast(`RPA job started: ${r.job_id || ""}`, "success");
    document.querySelector('#rpa-tabs [data-tab="jobs"]').click();
    await renderRpaJobs(await api.rpaJobs());
  } catch (err) { toast("Run failed: " + (err.message || err), "error"); }
}

if ($("btn-rpa-data-upload")) $("btn-rpa-data-upload").addEventListener("click", () =>
  $("rpa-data-file").click());
if ($("rpa-data-file")) $("rpa-data-file").addEventListener("change", async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  const fd = new FormData();
  fd.append("file", f);
  try {
    const r = await fetch("/api/rpa/data-upload", { method: "POST", body: fd });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || r.status);
    $("rpa-data").value = data.path;
    toast(`Data file uploaded: ${data.name} (${data.bytes} bytes).`, "success");
  } catch (err) {
    toast("Upload failed: " + (err.message || err), "error");
  }
  e.target.value = "";
});

/* ---------------- Activity log UI ---------------- */
if ($("nav-activity")) $("nav-activity").addEventListener("click", () => {
  renderActivityList();
  openModal("modal-activity");
});

function fmtTime(ts) {
  const d = new Date(ts * 1000);
  return d.toLocaleString();
}

async function renderActivityList() {
  const wrap = $("activity-list");
  let items = [];
  try { items = await api.activity(); }
  catch (e) { wrap.innerHTML = `<div class="ps-empty">Failed to load activity.</div>`; return; }
  if (items.length === 0) {
    wrap.innerHTML = `<div class="ps-empty">No activity yet.</div>`;
    return;
  }
  wrap.innerHTML = items.map(a => `
    <div class="ps-group-row">
      <span class="ps-tag">${esc(a.action)}</span>
      <span>${esc(a.username)}</span>
      ${a.target ? `<span class="ps-mono">${esc(a.target)}</span>` : ""}
      ${a.detail ? `<span class="dim">${esc(a.detail)}</span>` : ""}
      <span style="flex:1"></span>
      <span class="dim">${fmtTime(a.ts)}</span>
    </div>`).join("");
}

if ($("btn-activity-clear")) $("btn-activity-clear").addEventListener("click", async () => {
  if (!(await psConfirm({
    title: "Clear the activity log?",
    body: "All activity entries will be removed. This cannot be undone.",
    confirmLabel: "Clear", danger: true,
  }))) return;
  try {
    await api.clearActivity();
    toast("Activity log cleared", "success");
    renderActivityList();
  } catch (err) { toast("Clear failed: " + (err.message || err), "error"); }
});

/* ---------------- Users UI (admin only on the server) ---------------- */
if ($("nav-users")) $("nav-users").addEventListener("click", async () => {
  const me = await requireAuth().catch(() => null);
  if (!me) {
    toast("Could not verify your session — check the backend and retry.", "error");
    return;
  }
  if (me.role !== "admin") {
    toast("User management needs the admin role", "error");
    return;
  }
  await renderUsersList();
  openModal("modal-users");
});

const USER_ROLES = ["admin", "member", "viewer"];

async function renderUsersList() {
  const gen = (window.__usersGen = (window.__usersGen || 0) + 1);
  const wrap = $("users-list");
  const errBox = $("users-error");
  errBox.hidden = true;
  errBox.innerHTML = "";
  let users = [];
  try {
    users = await api.listUsers();
    if (gen !== window.__usersGen) return;  // L10 stale reply
  } catch (e) {
    if (gen !== window.__usersGen) return;
    wrap.innerHTML = "";
    errBox.hidden = false;
    errBox.innerHTML = `<span class="err">Could not load users: ${esc(e.message || e)}</span>`;
    toast("Could not load users: " + (e.message || e), "error");
    return;
  }
  if (users.length === 0) {
    wrap.innerHTML = `<div class="ps-empty">No users yet.</div>`;
    return;
  }
  wrap.innerHTML = users.map(u => `
    <div class="ps-group-row">
      <span class="ps-mono">${esc(u.username)}</span>
      <span class="dim">joined ${esc(relTime(u.created_at))}</span>
      <span style="flex:1"></span>
      <select class="ps-in" style="width:auto" data-user-role="${esc(u.username)}"
        aria-label="Role for ${esc(u.username)}">
        ${USER_ROLES.map(r => `<option value="${r}"${r === u.role ? " selected" : ""}>${r}</option>`).join("")}
      </select>
      <button class="ps-btn danger sm" data-user-del="${esc(u.username)}">Delete</button>
    </div>`).join("");
  wrap.querySelectorAll("[data-user-role]").forEach(sel => {
    sel.addEventListener("change", async () => {
      const username = sel.dataset.userRole;
      try {
        await api.setUserRole(username, sel.value);
        toast(`Role for "${username}" is now ${sel.value}`, "success");
      } catch (e) {
        toast("Role change failed: " + (e.message || e), "error");
      }
      await renderUsersList();
    });
  });
  wrap.querySelectorAll("[data-user-del]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const username = btn.dataset.userDel;
      if (!(await psConfirm({
        title: `Delete user "${username}"?`,
        body: "This account will no longer be able to sign in. This cannot be undone.",
        confirmLabel: "Delete", danger: true,
      }))) return;
      try {
        await api.deleteUser(username);
        toast(`User "${username}" deleted`, "success");
        await renderUsersList();
      } catch (e) {
        toast("Delete failed: " + (e.message || e), "error");
      }
    });
  });
}

if ($("form-user-new")) $("form-user-new").addEventListener("submit", async (e) => {
  e.preventDefault();
  const nameEl = $("user-new-name");
  const passEl = $("user-new-pass");
  const username = nameEl.value.trim();
  if (!username) { markInvalid(nameEl, "Username is required."); return; }
  if (!passEl.value) { markInvalid(passEl, "Password is required."); return; }
  try {
    await api.createUser(username, passEl.value, $("user-new-role").value);
    toast(`User "${username}" created`, "success");
    e.target.reset();
    $("user-new-role").value = "member";
    await renderUsersList();
  } catch (err) {
    toast("Create failed: " + (err.message || err), "error");
  }
});

function renderAll() {
  // Isolated steps: a throw in tags/stats must never block the table.
  // Returns false if any step failed so the caller does NOT record
  // the signature as rendered (that wedged the list stale).
  let ok = true;
  for (const step of [renderTags, renderStats, renderTable]) {
    try { step(); } catch (err) { ok = false; console.error("render step failed:", err); }
  }
  return ok;
}

/* ---------------- Actions ---------------- */
async function onAction(name, act, evt) {
  // Prevent double-clicks on launch - disable button immediately.
  const btn = evt && evt.target ? evt.target.closest("button") : null;
  if (act === "launch") {
    onAction._launching = onAction._launching || new Set();
    if (onAction._launching.has(name)) return;
    onAction._launching.add(name);
    if (btn) { btn.disabled = true; }
    setTimeout(() => {
      onAction._launching.delete(name);
      if (btn) { btn.disabled = false; }
    }, 5000);
  }
  try {
    if (act === "launch") {
      await api.launch(name, "single");
      toast(`Launching "${name}"…`, "success");
    } else if (act === "stop") {
      window._bulkLaunchGen = (window._bulkLaunchGen || 0) + 1;
      const r = await api.stop(name);
      // Honest toast: the backend returns the real status; only
      // "stopped" means the browser exit was proven.
      if (r && r.status === "stopped")
        toast(`Stopped "${name}".`, "success");
      else
        toast(`Close not confirmed for "${name}" — status: `
          + `${(r && r.status) || "unknown"}. Retry Close.`,
          "error");
    } else if (act === "delete") {
      if (!(await psConfirm({
        title: `Delete profile "${name}"?`,
        body: "It will move to Trash — you can restore it from there.",
        confirmLabel: "Delete", danger: true,
      }))) return;
      await api.deleteProfile(name);
      state.selected.delete(name);
      toast(`Deleted "${name}".`, "success");
    } else if (act === "health") {
      openHealth(name);
      return; // no immediate refresh needed
    } else if (act === "warmup") {
      openWarmup(name);
      return; // modal handles its own flow
    } else if (act === "cookies") {
      openCookies(name);
      return; // no immediate refresh needed
    } else if (act === "edit") {
      openEdit(name);
      return; // modal handles its own flow
    } else if (act === "menu") {
      showRowMenu(name, evt);
      return;
    }
    await refreshProfiles();
  } catch (e) {
    toast(actionError(act, name, e), "error");
  }
}

/* Row dropdown menu (AdsPower-style). */
let rowMenuName = null;
function showRowMenu(name, evt) {
  rowMenuName = name;
  const menu = $("row-menu");
  // Close any existing menu first.
  menu.hidden = true;
  document.removeEventListener("click", _rowMenuClose);
  menu.hidden = false;
  // Position near the clicked button (fallback to cursor/right side).
  let top = window.innerHeight / 2 - 100, left = window.innerWidth - 220;
  try {
    const t = (evt && evt.target && evt.target.closest) ? evt.target.closest("button") : null;
    if (t) {
      const rect = t.getBoundingClientRect();
      top = Math.max(8, Math.min(rect.bottom + 4, window.innerHeight - 320));
      left = Math.max(rect.right - 200, 8);
    }
  } catch {}
  menu.style.top = top + "px";
  menu.style.left = left + "px";
  // Close on outside click or Escape.
  _rowMenuClose = (e) => {
    if (!menu.contains(e.target)) {
      menu.hidden = true;
      document.removeEventListener("click", _rowMenuClose);
      document.removeEventListener("keydown", _rowMenuEsc);
    }
  };
  _rowMenuEsc = (e) => {
    if (e.key === "Escape") {
      menu.hidden = true;
      document.removeEventListener("click", _rowMenuClose);
      document.removeEventListener("keydown", _rowMenuEsc);
    }
  };
  setTimeout(() => {
    document.addEventListener("click", _rowMenuClose);
    document.addEventListener("keydown", _rowMenuEsc);
  }, 10);
}
let _rowMenuClose = null, _rowMenuEsc = null;
document.querySelectorAll('#row-menu [data-menu]').forEach(btn => {
  btn.addEventListener("click", async () => {
    const action = btn.dataset.menu;
    const name = rowMenuName;
    $("row-menu").hidden = true;
    if (!name) return;
    if (action === "edit") openEdit(name);
    else if (action === "edit-proxy") openEdit(name, "proxy");
    else if (action === "edit-account") openEdit(name, "platform");
    else if (action === "edit-fingerprint") openEdit(name, "fingerprint");
    else if (action === "cookies") openCookies(name);
    else if (action === "copy") {
      try {
        await api.createProfile({ name: name + "-copy", copy_from: name });
        toast(`Profile copied as "${name}-copy".`, "success");
        await refreshProfiles();
      } catch (e) { toast(`Copy failed: ${e.message || e}`, "error"); }
    }
    else if (action === "cache") openCacheInfo(name);
    else if (action === "health") openHealth(name);
    else if (action === "warmup") openWarmup(name);
    else if (action === "delete") onAction(name, "delete");
  });
});

async function openCacheInfo(name) {
  try {
    const d = await api.get(`/api/profiles/${encodeURIComponent(name)}/cache`);
    const size = d.size_mb != null ? `${d.size_mb} MB` : "unknown";
    const clear = await psConfirm({
      title: `Clear cache for "${name}"?`,
      body: `Current cache size: ${size}. The browser rebuilds the cache as you browse.`,
      confirmLabel: "Clear cache",
    });
    if (clear) {
      await req("DELETE", `/api/profiles/${encodeURIComponent(name)}/cache`);
      toast("Cache cleared.", "success");
    }
  } catch (e) {
    toast(`Cache info unavailable: ${e.message || e}`, "error");
  }
}

function actionError(act, name, e) {
  const base = `Failed to ${act} "${name}": ${e.message || e}`;
  if (act === "delete" && e.status === 409) return `Cannot delete "${name}": stop it first. (${e.message})`;
  if (e.status === 404) return `"${name}" not found (it may already be gone).`;
  return base;
}

/* ---------------- VIP Analytics ---------------- */
function _donut(segs, size, thick, centerTop, centerBot) {
  // segs: [{val, color, label}]. Pure-SVG donut.
  const total = segs.reduce((a, s) => a + s.val, 0) || 1;
  const r = (size - thick) / 2, cx = size / 2, cy = size / 2;
  let ang = -90, paths = "";
  for (const s of segs) {
    if (!s.val) continue;
    const frac = s.val / total, a0 = ang, a1 = ang + frac * 360;
    ang = a1;
    const large = frac > 0.5 ? 1 : 0;
    const p = (a) => [cx + r * Math.cos(a * Math.PI / 180),
                      cy + r * Math.sin(a * Math.PI / 180)];
    const [x0, y0] = p(a0), [x1, y1] = p(a1);
    paths += `<path d="M ${x0} ${y0} A ${r} ${r} 0 ${large} 1 ${x1} ${y1}"
      fill="none" stroke="${s.color}" stroke-width="${thick}"/>`;
  }
  return `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">
    <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="#ffffff12" stroke-width="${thick}"/>
    ${paths}
    <text x="${cx}" y="${cy - 4}" text-anchor="middle" fill="var(--fg)" font-size="26" font-weight="700">${centerTop}</text>
    <text x="${cx}" y="${cy + 16}" text-anchor="middle" fill="var(--dim)" font-size="11">${centerBot}</text></svg>`;
}

function _hbars(rows, colorFn) {
  const max = Math.max(...rows.map(r => r.val), 1);
  return rows.map(r => `
    <div class="ps-an-row"><span class="ps-an-label">${esc(r.label)}</span>
    <div class="ps-an-track"><div class="ps-an-fill" style="width:${Math.round(100 * r.val / max)}%;background:${colorFn ? colorFn(r) : "#6aa8ff"}"></div></div>
    <span class="ps-an-val">${r.val}</span></div>`).join("");
}

async function renderAnalytics(force) {
  const body = $("analytics-body");
  body.innerHTML = `<div class="ps-empty"><div>Loading analytics…</div></div>`;
  let d;
  try {
    d = await api.analyticsOverview(force === true);
  } catch (e) {
    body.innerHTML = `<div class="ps-empty"><div>Failed to load analytics: ${esc(e.message || e)}</div></div>`;
    return;
  }
  d = d || {};
  d.profiles = d.profiles || {}; d.disk = d.disk || {};
  d.groups = d.groups || {}; d.proxies = d.proxies || {};
  d.issue_count = d.issue_count || 0;
  const s = d.sessions || {}, t = d.trust || {};
  const g = d.gmail || { logged_in: 0, pct: 0, total: 0 };
  g.logged_in = g.logged_in || 0; g.pct = g.pct || 0; g.total = g.total || 0;
  const sTotal = d.profiles.total || 1;
  const donut = _donut([
    { val: s.healthy || 0, color: "#3ddc84", label: "Healthy" },
    { val: s.no_gmail || 0, color: "#f5b942", label: "No Gmail" },
    { val: s.stale || 0, color: "#ff9f43", label: "Stale" },
    { val: s.empty || 0, color: "#8a8f98", label: "Empty" },
    { val: s.never || 0, color: "#5a5f6a", label: "Never" },
    { val: s.error || 0, color: "#ff6b6b", label: "Error" },
  ], 150, 20, g.logged_in, "Gmail in");
  const gmailRing = _donut([
    { val: g.pct, color: "#f5b942", label: "in" },
    { val: 100 - g.pct, color: "#ffffff12", label: "out" },
  ], 150, 20, g.pct + "%", "logged in");
  const trustAvg = t.avg || 0;
  const trustColor = t.avg == null ? "#8a8f98"
    : trustAvg >= 80 ? "#3ddc84" : trustAvg >= 60 ? "#f5b942" : "#ff6b6b";
  const trustRing = _donut([
    { val: trustAvg, color: trustColor, label: "score" },
    { val: 100 - trustAvg, color: "#ffffff12", label: "rest" },
  ], 150, 20, t.avg == null ? "—" : trustAvg, "avg trust");
  const legend = (items) => items.map(i =>
    `<span class="ps-an-legend"><i style="background:${i[1]}"></i>${esc(i[0])} <b>${i[2]}</b></span>`).join("");
  const issues = (d.issues || []).map(i =>
    `<div class="ps-an-issue"><span class="ps-an-issue-ic">${i.type === "stale_session" ? "&#9200;" : "&#9888;"}</span>
     <span class="ps-an-issue-name">${esc(i.profile)}</span>
     <span class="ps-an-issue-d">${esc(i.detail)}</span></div>`).join("");
  const acts = (d.activity || []).map(a => {
    const dt = a.ts ? new Date(a.ts * 1000).toLocaleString() : "";
    return `<div class="ps-an-act"><span class="ps-an-act-dot"></span>
      <div><div class="ps-an-act-t">${esc(a.action || "")}${a.target ? ` <span class="ps-an-act-tg">${esc(a.target)}</span>` : ""}</div>
      <div class="ps-an-act-s">${esc(a.user || "")} · ${esc(dt)}${a.detail ? " · " + esc(String(a.detail).slice(0, 80)) : ""}</div></div></div>`;
  }).join("");
  const groupsTop = ((d.groups && d.groups.top) || []).map(x => ({ label: x.name, val: x.count }));
  const relayLines = (d.relays || []).map(r =>
    `<div class="ps-an-issue"><span class="ps-an-issue-ic">${r.verdict === "proxy OK" ? "&#9989;" : "&#9888;"}</span>` +
    `<span class="ps-an-issue-name">${esc(r.profile)}</span>` +
    `<span class="ps-an-issue-d">proxy ${esc(r.upstream || "")}: ${esc(r.verdict)}</span></div>`).join("");
  const engines = Object.entries(d.engines || {}).map(([k, v]) => ({ label: k, val: v }));
  const tb = t.buckets || {};
  body.innerHTML = `
  <div class="ps-an-sub" style="margin-bottom:8px">As of ${d.as_of ? new Date(d.as_of * 1000).toLocaleTimeString() : "now"}${d.cached ? " (cached snapshot; running/relay counts refreshed)" : ""} · <button type="button" class="ps-btn ghost sm" id="btn-storage-diag">Storage diagnostic</button> <span id="storage-diag-out"></span></div>
  <div class="ps-an-hero">
    <div class="ps-an-card hero1"><div class="ps-an-ic">&#128101;</div>
      <div><div class="ps-an-v">${d.profiles.total || 0}</div><div class="ps-an-k">Total Profiles</div>
      <div class="ps-an-sub">${d.profiles.running || 0} running · ${d.profiles.starting || 0} starting · ${d.profiles.failed || 0} failed · ${d.profiles.stopped || 0} stopped${d.profiles.stopping ? ` · ${d.profiles.stopping} stopping` : ""}${d.profiles.other ? ` · ${d.profiles.other} other` : ""}</div></div></div>
    <div class="ps-an-card hero2"><div class="ps-an-ic">&#9993;</div>
      <div><div class="ps-an-v">${g.logged_in}</div><div class="ps-an-k">Gmail Logged In</div>
      <div class="ps-an-sub">${g.pct}% of fleet</div></div></div>
    <div class="ps-an-card hero3"><div class="ps-an-ic">&#128737;</div>
      <div><div class="ps-an-v">${t.avg == null ? "—" : trustAvg}</div><div class="ps-an-k">Avg Trust (consistency)</div>
      <div class="ps-an-sub">${t.scored || 0} of ${t.total != null ? t.total : d.profiles.total} scored · identity consistency only, not site trust</div></div></div>
    <div class="ps-an-card ${d.issue_count ? "hero-warn" : "hero-ok"}"><div class="ps-an-ic">${d.issue_count ? "&#9888;" : "&#9989;"}</div>
      <div><div class="ps-an-v">${d.issue_count}</div><div class="ps-an-k">Issues</div>
      <div class="ps-an-sub">${d.issue_count ? "need attention" : "all clear"}</div></div></div>
    <div class="ps-an-card hero5"><div class="ps-an-ic">&#128190;</div>
      <div><div class="ps-an-v">${d.disk.total_mb || 0}<small> MB</small></div><div class="ps-an-k">Disk Used</div>
      <div class="ps-an-sub">avg ${d.disk.avg_mb || 0} MB / profile${d.disk.trash_mb ? ` · ${d.disk.trash_mb} MB in trash` : ""}</div></div></div>
  </div>
  <div class="ps-an-donuts">
    <div class="ps-an-panel center"><h3>Session Health</h3>${donut}
      <div class="ps-an-legends">${legend([["Healthy", "#3ddc84", s.healthy || 0], ["No Gmail", "#f5b942", s.no_gmail || 0], ["Stale", "#ff9f43", s.stale || 0], ["Empty", "#8a8f98", s.empty || 0], ["Never", "#5a5f6a", s.never || 0], ["Error", "#ff6b6b", s.error || 0]])}</div></div>
    <div class="ps-an-panel center"><h3>Gmail Coverage</h3>${gmailRing}
      <div class="ps-an-legends">${legend([["Logged in", "#f5b942", g.logged_in], ["Not logged in", "#ffffff12", g.total - g.logged_in]])}</div></div>
    <div class="ps-an-panel center"><h3>Trust Score</h3>${trustRing}
      <div class="ps-an-legends">${legend([["Excellent 80+", "#3ddc84", tb.excellent || 0], ["Good 60+", "#a3d65c", tb.good || 0], ["Fair 40+", "#f5b942", tb.fair || 0], ["Poor <40", "#ff6b6b", tb.poor || 0]])}</div></div>
  </div>
  <div class="ps-an-cols">
    <div class="ps-an-panel"><h3>Top Groups</h3>${groupsTop.length ? _hbars(groupsTop) : '<div class="ps-an-sub">No groups yet</div>'}
      <div class="ps-an-sub" style="margin-top:8px">${d.groups.total || 0} groups · ${d.proxies.total || 0} proxies</div></div>
    <div class="ps-an-panel"><h3>Engines</h3>${engines.length ? _hbars(engines) : '<div class="ps-an-sub">—</div>'}</div>
  </div>
  <div class="ps-an-cols">
    <div class="ps-an-panel"><h3>Recent Activity</h3><div class="ps-an-feed">${acts || '<div class="ps-an-sub">No activity yet</div>'}</div></div>
    <div class="ps-an-panel"><h3>Issues ${d.issue_count ? `(${d.issue_count})` : ""}</h3>
      ${issues || '<div class="ps-an-sub">No issues — all clear ✓</div>'}
      ${d.issue_count > (d.issues || []).length ? `<div class="ps-an-sub">+${d.issue_count - (d.issues || []).length} more</div>` : ""}
      ${relayLines ? `<h3 style="margin-top:12px">Proxy relays</h3>${relayLines}` : ""}</div>
  </div>`;
}
if ($("analytics-refresh")) $("analytics-refresh").addEventListener("click", () => renderAnalytics(true));
document.addEventListener("click", async (e) => {
  if (!e.target || e.target.id !== "btn-storage-diag") return;
  const out = $("storage-diag-out");
  out.textContent = "checking…";
  try {
    const d = await req("GET", "/api/profiles/storage-diagnostic");
    const orphans = d.orphan_dirs || [];
    const missing = d.missing_dirs || [];
    out.textContent = `${d.profiles_total} profile(s): ${orphans.length} orphan dir(s), ${missing.length} missing dir(s)` +
      (orphans.length ? " · orphans: " + orphans.slice(0, 5).map(o => o.name || o).join(", ") : "") +
      (missing.length ? " · missing: " + missing.slice(0, 5).join(", ") : "");
  } catch (err) {
    out.textContent = "diagnostic failed: " + (err.message || err);
  }
});

/* ---------------- Proxy Scraper page ---------------- */
const scraperState = { proxies: [], checking: false };

function renderScraperTable() {
  const body = $("scraper-body");
  const rows = scraperState.proxies;
  if (!rows.length) {
    body.innerHTML = `<div class="ps-empty"><div>Click "Fetch proxies" to scrape verified free proxies.</div></div>`;
    return;
  }
  body.innerHTML = `<div class="ps-table-wrap"><table class="ps-table"><thead><tr>
    <th>#</th><th>Proxy</th><th>Type</th><th>Country</th><th>Anonymity</th>
    <th>Feed latency</th><th>Health</th><th></th></tr></thead><tbody>` +
    rows.map((p, i) => {
      const h = p.check
        ? (p.check.checking
            ? `<span class="ps-dim">… checking</span>`
            : p.check.ok
            ? `<span class="ps-ok">✓ ${p.check.latency_ms ?? "?"}ms${p.check.exit_ip ? " · " + esc(p.check.exit_ip) : ""}</span>`
            : `<span class="ps-err">✗ ${esc((p.check.error || "failed").slice(0, 40))}</span>`)
        : `<span class="ps-dim">—</span>`;
      const g = p.google_ok ? `<span class="ps-g-badge" title="Verified to reach google.com">G</span>` : "";
      return `<tr><td>${i + 1}</td>
        <td class="ps-mono">${esc(p.host)}:${esc(String(p.port))} ${g}</td>
        <td>${esc(p.type || "")}</td><td>${esc(p.country || "—")}</td>
        <td>${esc(p.anonymity || "—")}</td>
        <td>${p.latency_ms != null ? p.latency_ms + "ms" : "—"}</td>
        <td>${h}</td>
        <td><button class="ps-btn ghost sm" data-sc-check="${i}">${p.check ? "Recheck" : "Check"}</button></td></tr>`;
    }).join("") + `</tbody></table></div>`;
  body.querySelectorAll("[data-sc-check]").forEach(b =>
    b.addEventListener("click", () => scraperCheckOne(parseInt(b.dataset.scCheck, 10))));
}

function updateScraperButtons() {
  const any = scraperState.proxies.length > 0;
  const working = scraperState.proxies.some(p => p.check && p.check.ok && !p.check.error);
  if ($("scraper-check-all")) $("scraper-check-all").disabled = !any;
  if ($("scraper-copy-fetched")) $("scraper-copy-fetched").disabled = !any;
  // Save / copy-working only once a check actually proved one works.
  if ($("scraper-save")) $("scraper-save").disabled = !working;
  if ($("scraper-copy-working2")) $("scraper-copy-working2").disabled = !working;
}
async function scraperCheckOne(i) {
  const p = scraperState.proxies[i];
  if (!p) return;
  p.check = { checking: true };
  renderScraperTable();
  try {
    p.check = await api.scraperCheck({ host: p.host, port: p.port, type: p.type });
  } catch (e) {
    p.check = { ok: false, error: e.message || String(e) };
  }
  renderScraperTable();
  updateScraperButtons();
}

async function scraperCheckAll() {
  if (scraperState.checking) return;
  scraperState.checking = true;
  $("scraper-check-all").disabled = true;
  // Sequential with small concurrency to avoid hammering.
  const queue = scraperState.proxies.map((_, i) => i);
  const workers = Array.from({ length: 5 }, async () => {
    while (queue.length) {
      const i = queue.shift();
      const p = scraperState.proxies[i];
      p.check = { checking: true };
      renderScraperTable();
      try {
        p.check = await api.scraperCheck({ host: p.host, port: p.port, type: p.type });
      } catch (e) {
        p.check = { ok: false, error: e.message || String(e) };
      }
      renderScraperTable();
    }
  });
  await Promise.all(workers);
  scraperState.checking = false;
  updateScraperButtons();
  const ok = scraperState.proxies.filter(p => p.check && p.check.ok).length;
  toast(`Checked ${scraperState.proxies.length}: ${ok} working`, ok ? "success" : "info");
}

function scraperFilters() {
  const types = [];
  if ($("sf-http").checked) types.push("http");
  if ($("sf-socks5").checked) types.push("socks5");
  if ($("sf-socks4").checked) types.push("socks4");
  const rawCountries = ($("sf-countries").value || "").split(",")
    .map(s => s.trim().toUpperCase()).filter(Boolean);
  const countries = rawCountries.filter(s => /^[A-Z]{2}$/.test(s));
  const invalidCountries = rawCountries.filter(s => !/^[A-Z]{2}$/.test(s));
  return {
    limit: Math.max(1, Math.min(parseInt($("scraper-limit").value || "20", 10), 500)),
    types,
    invalidCountries,
    countries: countries.length ? countries : null,
    anonymity: $("sf-anonymity").value || "",
    google_only: $("sf-google").checked,
    no_datacenter: $("sf-nodc").checked,
    max_latency: parseInt($("sf-latency").value || "0", 10) || 0,
  };
}

async function scraperLoadStats() {
  const el = $("scraper-stats");
  if (!el) return;
  try {
    const s = await api.scraperStats();
    el.innerHTML = `<b>${s.total || 0}</b> proxies in hourly feed · ` +
      `<b>${s.google_verified || 0}</b> Google-verified · ` +
      Object.entries(s.types || {}).map(([k, v]) => `${esc(k)}: <b>${v}</b>`).join(" · ") +
      ` · ${(s.countries || []).length} countries`;
  } catch (e) {
    el.innerHTML = `<span class="ps-dim">Feed stats unavailable</span>`;
  }
}

function copyText(t, msg) {
  const done = () => toast(msg || "Copied", "success");
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(t).then(done, () => fallbackCopy(t, done));
  } else fallbackCopy(t, done);
}
function fallbackCopy(t, done) {
  const ta = document.createElement("textarea");
  ta.value = t; ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.appendChild(ta); ta.select();
  let okCopy = false;
  try { okCopy = document.execCommand("copy"); } catch (e) { okCopy = false; }
  if (okCopy) done(); else toast("Copy failed — select and copy manually", "error");
  document.body.removeChild(ta);
}
function proxyLine(p) {
  const user = p.username || p.user || "";
  const pass = p.password || p.pass || "";
  const cred = user
    ? encodeURIComponent(user) + (pass ? ":" + encodeURIComponent(pass) : "") + "@"
    : "";
  return `${p.type || "http"}://${cred}${p.host}:${p.port}`;
}

// ---- Bulk test ----
let bulkState = { results: [] };
function renderBulkResults() {
  const el = $("bulk-results");
  const rows = bulkState.results;
  if (!rows.length) { el.innerHTML = ""; return; }
  el.innerHTML = `<div class="ps-table-wrap"><table class="ps-table"><thead><tr>
    <th>#</th><th>Proxy</th><th>Type</th><th>Status</th><th>Latency</th><th>Exit IP</th><th>Error</th>
    </tr></thead><tbody>` + rows.map((r, i) => {
      const ok = r.ok && !r.error;
      const st = ok ? `<span class="ps-ok">✓ working</span>`
        : r.ok ? `<span class="ps-warn">~ TCP only</span>`
        : `<span class="ps-err">✗ dead</span>`;
      return `<tr><td>${i + 1}</td><td class="ps-mono">${esc(r.host || r.line || "")}${r.port ? ":" + r.port : ""}</td>
        <td>${esc(r.type || "—")}</td><td>${st}</td>
        <td>${r.latency_ms != null ? r.latency_ms + "ms" : "—"}</td>
        <td class="ps-mono">${esc(r.exit_ip || "—")}</td>
        <td class="ps-dim">${esc((r.error || "").slice(0, 60))}</td></tr>`;
    }).join("") + `</tbody></table></div>`;
}
if ($("bulk-test-btn")) $("bulk-test-btn").addEventListener("click", async () => {
  const lines = ($("bulk-ta").value || "").split("\n").map(s => s.trim()).filter(Boolean);
  if (!lines.length) { toast("Pehle proxy list paste karo", "error"); return; }
  const truncated = lines.length > 500;
  if (truncated)
    toast(`Only the first 500 of ${lines.length} lines will be tested`, "info");
  setText("bulk-status", truncated
    ? `Testing first 500 of ${lines.length}…` : `Testing ${lines.length}…`);
  $("bulk-test-btn").disabled = true;
  try {
    const d = await api.scraperBulkCheck(lines.slice(0, 500), 10);
    bulkState.results = d.results || [];
    renderBulkResults();
    setText("bulk-status", `${d.working}/${d.total} working`
      + (truncated ? ` (first 500 of ${lines.length} lines tested)` : ""));
    $("bulk-copy-working").disabled = !d.working;
    $("bulk-copy-all").disabled = !bulkState.results.length;
    toast(`${d.working}/${d.total} working`, d.working ? "success" : "error");
  } catch (e) {
    setText("bulk-status", "Failed: " + (e.message || e));
  } finally {
    $("bulk-test-btn").disabled = false;
  }
});
if ($("bulk-copy-working")) $("bulk-copy-working").addEventListener("click", () => {
  const w = bulkState.results.filter(r => r.ok && !r.error && r.host);
  copyText(w.map(proxyLine).join("\n"), `${w.length} working copied`);
});
if ($("bulk-copy-all")) $("bulk-copy-all").addEventListener("click", () => {
  copyText(bulkState.results.filter(r => r.host).map(proxyLine).join("\n"), "All copied");
});
if ($("scraper-copy-fetched")) $("scraper-copy-fetched").addEventListener("click", () => {
  copyText(scraperState.proxies.map(proxyLine).join("\n"), `${scraperState.proxies.length} copied`);
});
if ($("scraper-copy-working2")) $("scraper-copy-working2").addEventListener("click", () => {
  const w = scraperState.proxies.filter(p => p.check && p.check.ok && !p.check.error);
  copyText(w.map(proxyLine).join("\n"), `${w.length} working copied`);
});
if ($("scraper-fetch")) $("scraper-fetch").addEventListener("click", async () => {
  const filters = scraperFilters();
  if (!filters.types.length) {
    toast("Select at least one proxy type (none selected ≠ all types)", "error");
    return;
  }
  if (filters.invalidCountries.length) {
    toast("Invalid country code(s): " + filters.invalidCountries.join(", ")
      + " — use 2-letter codes like US, DE", "error");
    return;
  }
  delete filters.invalidCountries;
  setHtml("scraper-body", `<div class="ps-empty"><div>Fetching verified proxies…</div></div>`);
  try {
    const d = await api.scraperFetch(filters);
    scraperState.proxies = (d.proxies || []).map(p => ({ ...p, check: null }));
    renderScraperTable();
    updateScraperButtons();
    toast(`Fetched ${scraperState.proxies.length} proxies`, "success");
  } catch (e) {
    setHtml("scraper-body", `<div class="ps-empty"><div>Fetch failed: ${esc(e.message || e)}</div></div>`);
  }
});
if ($("scraper-check-all")) $("scraper-check-all").addEventListener("click", scraperCheckAll);
if ($("scraper-save")) $("scraper-save").addEventListener("click", async () => {
  const working = scraperState.proxies.filter(p => p.check && p.check.ok);
  if (!working.length) { toast("No working proxies to save — check them first", "info"); return; }
  try {
    const d = await api.scraperSave(working);
    // Honest result: a fully-skipped save is not a success toast.
    if (d.added.length)
      toast(`Saved ${d.added.length} proxies` +
            (d.skipped ? ` (${d.skipped} skipped)` : ""), "success");
    else
      toast(`No proxies saved` +
            (d.skipped ? ` — ${d.skipped} skipped` : ""), "error");
    await refreshProfiles();
  } catch (e) {
    toast("Save failed: " + (e.message || e), "error");
  }
});

/* ---------------- Refresh loop ---------------- */
let refreshing = false;

// Cheap signature of the currently rendered page: if a refresh returns
// the same total, tag counts and per-row name/status/tag/group, the
// DOM is already truthful and re-rendering would only flicker.
function profilesSignature() {
  const rows = state.profiles.map(p => [
    p.name, p.status || "", p.client_tag || "", p.group_name || "",
    p.error || "", JSON.stringify(p.identity_health || null),
    p.remark || "", p.proxy_label || "", p.last_used || "",
    JSON.stringify(p.tags || []), p.platform_acct || "",
    p.held_by || "",
  ].join("\u0001"));
  return JSON.stringify([
    state.total, state.total_pages, state.page, state.page_size,
    state.query, state.tag, state.multiTag, state.group,
    state.tag_counts, state.multi_tag_counts, state.aggregates,
    // L9: selection is NOT in the signature — toggling a checkbox
    // already updates the DOM + bulk bar, and including it forced a
    // full re-render (focus loss) on the next auto-refresh.
    rows,
  ]);
}

/* Skeleton rows shown in the profiles table until the first data lands
 * (matches the static placeholder rows in index.html). */
function renderProfilesSkeleton() {
  const body = $("profiles-body");
  if (!body) return;
  const row = `<tr class="ps-skeleton-row"><td colspan="11"><div class="ps-skeleton">&nbsp;</div></td></tr>`;
  body.innerHTML = row.repeat(4);
}

function renderProfilesError(message) {
  // First load failed/hung: show the error + retry, never skeleton
  // forever (Dec 12 regression).
  const body = $("profiles-body");
  if (!body) return;
  body.innerHTML = `<tr><td colspan="11"><div class="ps-empty">
    Profiles failed to load: ${esc(message || "backend error")}<br>
    <button class="ps-btn primary sm" id="profiles-retry" style="margin-top:8px">Retry</button>
    </div></td></tr>`;
  const btn = $("profiles-retry");
  if (btn) btn.addEventListener("click", () => {
    refreshProfiles._sig = null;
    renderProfilesSkeleton();
    refreshProfiles();
  });
}

async function refreshProfiles() {
  if (refreshing) {
    // Never drop a refresh requested mid-flight (search/tag/group
    // change): queue one trailing run and resolve after it.
    if (!refreshProfiles._pendingPromise) {
      refreshProfiles._pendingPromise = new Promise(resolve => {
        refreshProfiles._pendingResolve = resolve;
      });
    }
    return refreshProfiles._pendingPromise;
  }
  refreshing = true;
  try {
    await refreshProfilesOnce();
  } finally {
    refreshing = false;
    if (refreshProfiles._pendingPromise) {
      const resolve = refreshProfiles._pendingResolve;
      refreshProfiles._pendingPromise = null;
      refreshProfiles._pendingResolve = null;
      refreshProfiles().then(resolve, resolve);
    }
  }
}

async function refreshProfilesOnce() {
  try {
    let data = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      data = await api.listProfiles({
        page: state.page,
        page_size: state.page_size,
        search: state.query,
        group: state.group,
        tag: state.tag || "",
        multi_tag: state.multiTag || "",
      });
      const tp = data.total_pages || 1;
      if (state.page > tp) {
        // Clamp AND refetch — clamping alone showed an empty page.
        state.page = Math.max(1, tp);
        continue;
      }
      break;
    }
    state.profiles = data.profiles || [];
    state.total = data.total || 0;
    state.total_pages = data.total_pages || 1;
    state.tag_counts = data.tag_counts || {};
    state.multi_tag_counts = data.multi_tag_counts || {};
    state.aggregates = data.aggregates || null;
    setConn(true);
  } catch (e) {
    setConn(false);
    if (!refreshProfiles._failed) toast("Cannot reach backend: " + (e.message || e), "error");
    refreshProfiles._failed = true;
    if (!refreshProfiles._loadedOnce)
      renderProfilesError(e.message || e);
    return;
  }
  refreshProfiles._failed = false;
  const sig = profilesSignature();
  if (sig === refreshProfiles._sig && refreshProfiles._loadedOnce)
    return; // nothing changed — skip re-render
  let rendered = false;
  try {
    rendered = renderAll();
  } catch (e) {
    refreshProfiles._sig = null;
    renderProfilesError("render error: " + (e.message || e));
    return;
  }
  // Only record the signature when every render step succeeded;
  // otherwise the next refresh retries instead of wedging stale.
  refreshProfiles._sig = rendered ? sig : null;
  refreshProfiles._loadedOnce = true;
}

// Throttled load-failure toast: signal the failure (M8) without
// spamming when several selects refresh in a row.
function loadFailToast(key, message) {
  const now = Date.now();
  window.__loadFailAt = window.__loadFailAt || {};
  if (now - (window.__loadFailAt[key] || 0) < 10000) return;
  window.__loadFailAt[key] = now;
  toast(message, "error");
}
async function refreshGroups() {
  try {
    state.groups = await api.listGroups();
  } catch (e) {
    // M8: keep last-known groups — emptying them made every group
    // select show only "Ungrouped" and an edit save could silently
    // ungroup the profile.
    loadFailToast("groups",
      "Could not load groups (" + (e.message || e) +
      ") — showing the last known list.");
    return;
  }
  const sel = $("group-filter");
  const cur = sel.value;
  sel.innerHTML = `<option value="">All groups</option>
    <option value="__ungrouped__">Ungrouped</option>` +
    state.groups.map(g =>
      `<option value="${esc(g.name)}">${esc(g.name)} (${g.profile_count})</option>`
    ).join("");
  // Restore selection if the group still exists.
  if ([...sel.options].some(o => o.value === cur)) sel.value = cur;
  else { sel.value = ""; state.group = ""; }
}

function setConn(up) {
  const foot = $("conn-foot");
  foot.classList.toggle("live", up);
  foot.classList.toggle("down", !up);
  setText("conn-label", up ? "Backend online" : "Backend offline");
  setText("refresh-note", up ? "auto-refresh 5s" : "");
}

function autoRefresh() {
  // Pause while the owner is interacting: a re-render would destroy an
  // open modal's form state or the open row menu.
  if (document.querySelector(".ps-overlay:not([hidden])")) return;
  const menu = $("row-menu");
  if (menu && !menu.hidden) return;
  refreshProfiles();
}

setInterval(autoRefresh, 5000);

/* ---------------- Modals ---------------- */
let _modalSeq = 0;
// L8: sidebar highlight follows the open modal section, and returns
// to the current view when the last modal closes.
const MODAL_NAV = {
  "modal-trash": "nav-trash", "modal-proxies": "nav-proxies",
  "modal-sync": "nav-sync", "modal-rpa": "nav-rpa",
  "modal-warmup": "nav-warmup", "modal-activity": "nav-activity",
  "modal-users": "nav-users", "modal-bulk": "nav-bulk",
  "modal-migrate": "nav-import", "modal-proxy-tools": "nav-proxy-tools",
  "modal-backups": "nav-backups", "modal-api": "nav-api",
  "modal-prefs": "nav-prefs",
};
function setNavActive(navId) {
  document.querySelectorAll(".ps-navitem").forEach(el =>
    el.classList.toggle("active", el.id === navId));
}
function restoreNavActive() {
  const viewNav = { profiles: "nav-profiles", analytics: "nav-analytics",
                    scraper: "nav-scraper" };
  setNavActive(viewNav[window.__currentView] || "nav-profiles");
}
function openModal(id) {
  const el = $(id);
  if (!el) return;
  clearModalSecrets(el);  // L12/M5: never reopen onto typed secrets
  el.hidden = false;
  el.dataset.openSeq = String(++_modalSeq);
  if (MODAL_NAV[id]) setNavActive(MODAL_NAV[id]);
  const first = el.querySelector("input[type=text], select");
  if (first) setTimeout(() => first.focus(), 50);
}
// Any close path (direct hidden=true included): clear secrets, and
// when no overlay remains, restore the view's sidebar highlight.
document.querySelectorAll(".ps-overlay").forEach(bd => {
  new MutationObserver(() => {
    if (!bd.hidden) return;
    clearModalSecrets(bd);
    if (!document.querySelector(".ps-overlay:not([hidden])"))
      restoreNavActive();
  }).observe(bd, { attributes: true, attributeFilter: ["hidden"] });
});
function closeModal(el) {
  const bd = el.closest(".ps-overlay");
  if (bd) bd.hidden = true;
}
function editFormDirty() {
  try {
    if (!window.__editInitial) return false;
    return JSON.stringify(collectEditPayload())
      !== JSON.stringify(window.__editInitial);
  } catch { return false; }
}
// M5/L12: typed secrets and the shown-once API key must not sit in
// hidden DOM after the modal closes (or before it reopens).
function clearModalSecrets(bd) {
  if (!bd) return;
  if (bd.id === "modal-api") {
    const box = $("api-key-once");
    if (box) { box.innerHTML = ""; box.hidden = true; }
  } else if (bd.id === "modal-users") {
    if ($("user-new-pass")) $("user-new-pass").value = "";
  } else if (bd.id === "modal-backups") {
    if ($("bk-password")) $("bk-password").value = "";
    if ($("totp-secret")) $("totp-secret").value = "";
  }
}
async function closeOverlayGuarded(bd) {
  // Blocking change-password gate is never dismissable.
  if (bd.id === "modal-change-password" && bd.dataset.blocking) return;
  // Backdrop/Escape must not silently discard unsaved edit input.
  if (bd.id === "modal-edit" && editFormDirty()) {
    const discard = await psConfirm({
      title: "Discard unsaved changes?",
      body: "The edit form has changes that have not been saved.",
      confirmLabel: "Discard", danger: true,
    });
    if (!discard) return;
  }
  clearModalSecrets(bd);
  bd.hidden = true;
}
// M4: X/Cancel go through the SAME guarded close as backdrop/Escape
// — they used to hide the edit modal unconditionally, silently
// discarding unsaved input.
document.querySelectorAll("[data-close]").forEach(b =>
  b.addEventListener("click", () => {
    const bd = b.closest(".ps-overlay");
    if (bd) closeOverlayGuarded(bd);
    else closeModal(b);
  }));
document.querySelectorAll(".ps-overlay").forEach(bd =>
  bd.addEventListener("mousedown", (e) => {
    // Blocking change-password (seeded-admin gate) is not dismissable.
    if (bd.id === "modal-change-password" && bd.dataset.blocking) return;
    if (e.target === bd && bd.id !== "modal-confirm") closeOverlayGuarded(bd);
  }));
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  if (_confirmSettle) return;  // confirm handler settles only itself
  const menu = $("row-menu");
  if (menu && !menu.hidden) {
    menu.hidden = true; e.stopImmediatePropagation(); return;
  }
  // Close only the topmost overlay, never the whole stack.
  const open = [...document.querySelectorAll(".ps-overlay:not([hidden])")]
    .sort((a, b) => (+a.dataset.openSeq || 0) - (+b.dataset.openSeq || 0));
  const top = open[open.length - 1];
  // Blocking change-password (seeded-admin gate) ignores Escape.
  if (top && top.id === "modal-change-password" && top.dataset.blocking)
    return;
  if (top) {
    // The guarded close may open the confirm dialog synchronously;
    // this same keypress must not then settle it via the confirm
    // Escape handler registered below.
    e.stopImmediatePropagation();
    closeOverlayGuarded(top);
  }
});
/* Enter routing (M5): fields whose Enter must not submit the form. */
document.addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  const id = e.target && e.target.id;
  if (id === "sync-nav-url") {
    e.preventDefault(); $("btn-sync-nav")?.click();
  } else if (id === "rpa-inspect-url") {
    e.preventDefault(); $("btn-rpa-inspect")?.click();
  } else if (id === "migrate-live-key") {
    e.preventDefault(); $("btn-migrate-connect")?.click();
  } else if (e.target.closest
      && e.target.closest("#form-new-page, #form-edit")
      && e.target.matches("input[type=text], input[type=password],"
        + " input[type=number], input[type=url], input[type=email],"
        + " input[type=tel], input[type=search]")) {
    // Stray Enter in create/edit must not submit half-filled forms.
    e.preventDefault();
  }
});

/* ---------------- Confirm dialog ----------------
 * psConfirm({title, body, confirmLabel, danger}) -> Promise<boolean>:
 * the app's one styled replacement for the native browser dialog.
 * Resolves true on confirm, false on cancel / backdrop click / Escape. */
let _confirmSettle = null;
function psConfirm({ title, body, confirmLabel, danger, focusCancel } = {}) {
  const bd = $("modal-confirm");
  if (!bd) return Promise.resolve(false);
  if (_confirmSettle) _confirmSettle(false); // never stack two dialogs
  $("confirm-title").textContent = title || "Are you sure?";
  $("confirm-body").textContent = body || "";
  const ok = $("confirm-ok");
  ok.textContent = confirmLabel || "Confirm";
  ok.className = "ps-btn " + (danger ? "danger" : "primary");
  bd.hidden = false;
  // Focus the safe choice on destructive dialogs, the action otherwise.
  // focusCancel: multi-profile launch — a stray Enter/Space must
  // not confirm starting many profiles.
  ((danger || focusCancel) ? $("confirm-cancel") : ok).focus();
  return new Promise((resolve) => { _confirmSettle = resolve; });
}
function _settleConfirm(v) {
  const bd = $("modal-confirm");
  if (bd) bd.hidden = true;
  const settle = _confirmSettle;
  _confirmSettle = null;
  if (settle) settle(v);
}
if ($("confirm-ok")) $("confirm-ok").addEventListener("click", () => _settleConfirm(true));
if ($("confirm-cancel")) $("confirm-cancel").addEventListener("click", () => _settleConfirm(false));
if ($("modal-confirm")) $("modal-confirm").addEventListener("mousedown", (e) => {
  if (e.target === $("modal-confirm")) _settleConfirm(false);
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && _confirmSettle) _settleConfirm(false);
});

async function loadProxyOptions(selId, keepOption) {
  const sel = $(selId);
  if (!sel) return;
  try {
    state.proxies = await api.listProxies();
    state.proxiesLoaded = true;
  } catch (e) {
    // M8: keep last-known proxies, but say so — a stale list with
    // no signal reads as truth.
    loadFailToast("proxies",
      "Could not load proxies (" + (e.message || e) +
      ") — showing the last known list.");
  }
  const cur = sel.value;
  sel.innerHTML =
    (keepOption ? `<option value="__keep__">Keep unchanged</option>` : "") +
    `<option value="">None (direct)</option>` + state.proxies.map(p =>
    `<option value="${esc(p.name)}">${esc(p.name)} (${esc(p.type)}://${esc(p.host)}:${esc(p.port)})</option>`
  ).join("");
  if ([...sel.options].some(o => o.value === cur)) sel.value = cur;
}

/* ---------------- Bulk import ---------------- */
if ($("form-bulk")) $("form-bulk").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (window.__bulkImporting) return;
  const file = $("bulk-file").files[0];
  if (!file) { toast("Choose a file first.", "error"); return; }
  const tag = $("bulk-tag").value.trim();
  const box = $("bulk-result");
  box.hidden = false;
  box.innerHTML = "Importing&hellip;";
  const isJson = file.name.toLowerCase().endsWith(".json");
  window.__bulkImporting = true;
  const _bulkBtn = e.target.querySelector('[type="submit"]');
  if (_bulkBtn) _bulkBtn.disabled = true;
  try {
    let created, skipped, errors;
    if (isJson) {
      const text = await file.text();
      const data = JSON.parse(text);
      const res = await api.importProfiles(data);
      created = (res.created || []).length;
      skipped = (res.skipped || []).length;
      errors = [];
      box.innerHTML =
        `<span class="ok">Created: ${created}</span> &middot; ` +
        `<span class="warn">Skipped: ${skipped}</span>` +
        (res.created.length
          ? `<div class="dim">${res.created.map(esc).join(", ")}</div>` : "");
    } else {
      const res = await api.bulkImport(file, tag);
      created = res.created || 0; skipped = res.skipped || 0;
      errors = Array.isArray(res.errors) ? res.errors : [];
      box.innerHTML =
        `<span class="ok">Created: ${created}</span> &middot; ` +
        `<span class="warn">Skipped: ${skipped}</span> &middot; ` +
        `<span class="${errors.length ? "err" : ""}">Errors: ${errors.length}</span>` +
        (errors.length
          ? `<ul>${errors.slice(0, 12).map(x => `<li>${esc(typeof x === "string" ? x : JSON.stringify(x))}</li>`).join("")}` +
            (errors.length > 12 ? `<li>&hellip;and ${errors.length - 12} more</li>` : "") + `</ul>`
          : "");
    }
    toast(`Import done: ${created} created, ${skipped} skipped.`,
      "success");
    await refreshProfiles();
  } catch (err) {
    box.innerHTML = `<span class="err">Import failed: ${esc(err.message || err)}</span>`;
    toast("Import failed: " + (err.message || err), "error");
  } finally {
    window.__bulkImporting = false;
    if (_bulkBtn) _bulkBtn.disabled = false;
  }
});

/* ---------------- Migrate import (AdsPower / GoLogin / Multilogin) ---------------- */
let migrateMode = "file";

function setMigrateMode(mode) {
  migrateMode = mode;
  document.querySelectorAll("#migrate-mode .ps-seg-btn").forEach(b =>
    b.classList.toggle("active", b.dataset.val === mode));
  $("migrate-pane-file").hidden = mode !== "file";
  $("migrate-pane-live").hidden = mode !== "live";
  $("migrate-pane-txt").hidden = mode !== "txt";
  $("btn-migrate-file-submit").hidden = mode === "live";
  $("btn-migrate-file-submit").textContent =
    mode === "txt" ? "Import .txt session" : "Import";
}

if ($("migrate-mode")) $("migrate-mode").addEventListener("click", (e) => {
  const btn = e.target.closest(".ps-seg-btn");
  if (btn) setMigrateMode(btn.dataset.val);
});

async function connectLiveAdsPower() {
  const box = $("migrate-live-result");
  const sel = $("migrate-live-profile");
  box.hidden = false;
  box.innerHTML = "Connecting to AdsPower&hellip;";
  // An API key typed here is saved to this PC's settings first (never
  // echoed back); an empty field leaves any saved key untouched.
  const key = $("migrate-live-key").value.trim();
  try {
    if (key) {
      await api.savePreferences({ adspower_api_key: key });
      $("migrate-live-key").value = "";
    }
    const res = await api.migrateLiveProfiles();
    const profiles = res.profiles || [];
    sel.innerHTML = profiles.length
      ? profiles.map(p =>
          `<option value="${esc(p.id || p.no)}">${esc(p.name)}` +
          (p.group_name ? ` (${esc(p.group_name)})` : "") +
          (p.running ? " — running" : "") + `</option>`).join("")
      : `<option value="">No AdsPower profiles found</option>`;
    box.innerHTML = profiles.length
      ? `<span class="ok">Connected: ${profiles.length} AdsPower profile(s) found.</span>`
      : `<span class="warn">Connected, but AdsPower has no profiles yet.</span>`;
  } catch (err) {
    sel.innerHTML = `<option value="">— Connect to load profiles —</option>`;
    box.innerHTML = `<span class="err">${esc(err.message || err)}</span>`;
  }
}

if ($("btn-migrate-connect")) $("btn-migrate-connect").addEventListener(
  "click", connectLiveAdsPower);

async function doLiveFullSessionImport() {
  const sel = $("migrate-live-profile");
  const box = $("migrate-live-result");
  const ref = sel.value;
  if (!ref) { toast("Connect and choose an AdsPower profile first.", "error"); return; }
  const btn = $("btn-migrate-live-import");
  btn.disabled = true;
  box.hidden = false;
  box.innerHTML = "Importing the full session&hellip; this can take a minute.";
  try {
    const res = await api.migrateFullSession({ profile_id: ref });
    box.innerHTML =
      `<span class="ok">Profile created: ${esc(res.profile)}</span> &middot; ` +
      `Tabs: ${res.tabs || 0} &middot; Cookies: ${res.cookies || 0} &middot; ` +
      `Sites data: ${res.origins || 0}` +
      ((res.notes || []).length
        ? `<ul>${res.notes.map(n => `<li>${esc(n)}</li>`).join("")}</ul>` : "");
    toast(`Full session imported: "${res.profile}".`, "success");
    await refreshProfiles();
  } catch (err) {
    box.innerHTML = `<span class="err">Import failed: ${esc(err.message || err)}</span>`;
    toast("Full session import failed: " + (err.message || err), "error");
  } finally {
    btn.disabled = false;
  }
}

if ($("btn-migrate-live-import")) $("btn-migrate-live-import").addEventListener(
  "click", doLiveFullSessionImport);

async function doTxtSessionImport() {
  const file = $("migrate-txt-file").files[0];
  const box = $("migrate-txt-result");
  if (!file) { toast("Choose the AdsPower .txt file first.", "error"); return; }
  const btn = $("btn-migrate-file-submit");
  btn.disabled = true;
  box.hidden = false;
  box.innerHTML = "Importing the .txt session&hellip;";
  try {
    const res = await api.migrateTxtSession(
      file, $("migrate-txt-name").value.trim(),
      $("migrate-txt-engine").value);
    /* Counts-only display: whitelist numeric counters + the created
       profile name; never render cookie/session values. */
    const parts = [];
    if (res.profile) parts.push(`Profile created: ${esc(res.profile)}`);
    for (const key of ["cookies", "origins", "tabs", "created",
                       "imported", "skipped", "errors"]) {
      const v = res[key];
      if (typeof v === "number") parts.push(`${key}: ${v}`);
      else if (Array.isArray(v)) parts.push(`${key}: ${v.length}`);
    }
    box.innerHTML = `<span class="ok">${parts.join(" &middot; ") || "Import complete."}</span>`;
    toast("AdsPower .txt session imported.", "success");
    await refreshProfiles();
  } catch (err) {
    box.innerHTML = `<span class="err">Import failed: ${esc(err.message || err)}</span>`;
    toast("Import failed: " + (err.message || err), "error");
  } finally {
    btn.disabled = false;
  }
}

if ($("form-migrate")) $("form-migrate").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (migrateMode === "live") { doLiveFullSessionImport(); return; }
  if (migrateMode === "txt") { doTxtSessionImport(); return; }
  if (window.__migrating) return;
  const file = $("migrate-file").files[0];
  if (!file) { toast("Choose a JSON export file first.", "error"); return; }
  window.__migrating = true;
  const _migBtn = $("btn-migrate-file-submit");
  if (_migBtn) _migBtn.disabled = true;
  const source = $("migrate-source").value;
  const box = $("migrate-result");
  box.hidden = false;
  box.innerHTML = "Importing&hellip;";
  try {
    const res = await api.migrateImport(file, source);
    const created = res.created || 0;
    const skipped = Array.isArray(res.skipped) ? res.skipped : [];
    const errors = Array.isArray(res.errors) ? res.errors : [];
    box.innerHTML =
      `<span class="ok">Created: ${created}</span> &middot; ` +
      `<span class="warn">Skipped (duplicates): ${skipped.length}</span> &middot; ` +
      `<span class="${errors.length ? "err" : ""}">Errors: ${errors.length}</span>` +
      (skipped.length
        ? `<ul>${skipped.slice(0, 12).map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : "") +
      (errors.length
        ? `<ul>${errors.slice(0, 12).map(x => `<li>${esc(typeof x === "string" ? x : JSON.stringify(x))}</li>`).join("")}` +
          (errors.length > 12 ? `<li>&hellip;and ${errors.length - 12} more</li>` : "") + `</ul>`
        : "");
    toast(`Import done: ${created} created, ${skipped.length} skipped, ${errors.length} errors.`,
      errors.length ? "info" : "success");
    await refreshProfiles();
  } catch (err) {
    box.innerHTML = `<span class="err">Import failed: ${esc(err.message || err)}</span>`;
    toast("Import failed: " + (err.message || err), "error");
  } finally {
    window.__migrating = false;
    if (_migBtn) _migBtn.disabled = false;
  }
});

/* ---------------- Cookies modal ---------------- */
state.cookiesProfile = null;

function openCookies(name) {
  state.cookiesProfile = name;
  $("ck-title").textContent = "Cookies — " + name;
  $("ck-result").hidden = true;
  $("ck-result").innerHTML = "";
  $("ck-file").value = "";
  if ($("ck-clear")) $("ck-clear").checked = false;
  openModal("modal-cookies");
}

if ($("btn-ck-export")) $("btn-ck-export").addEventListener("click", async () => {
  const name = state.cookiesProfile;
  if (!name) return;
  const box = $("ck-result");
  box.hidden = false;
  box.innerHTML = "Launching profile headless&hellip;";
  try {
    const res = await api.cookiesExport(name, $("ck-fmt").value);
    box.innerHTML = `<span class="ok">Exported ${res.cookie_count ?? 0} cookie(s) to:</span> <span class="ps-mono">${esc(res.path || "")}</span>`
      + (res.warning ? `<br><span class="warn">${esc(res.warning)}</span>` : "");
    toast(`Cookies exported for "${name}" (${res.cookie_count ?? 0}).`, "success");
  } catch (err) {
    box.innerHTML = `<span class="err">Export failed: ${esc(err.message || err)}</span>`;
    toast("Cookie export failed: " + (err.message || err), "error");
  }
});

if ($("btn-ck-import")) $("btn-ck-import").addEventListener("click", async () => {
  const name = state.cookiesProfile;
  if (!name) return;
  const file = $("ck-file").files[0];
  if (!file) { toast("Choose a cookie file first.", "error"); return; }
  const clear = $("ck-clear").checked;
  const box = $("ck-result");
  box.hidden = false;
  box.innerHTML = "Launching profile headless&hellip;";
  try {
    const res = await api.cookiesImport(file, name, clear);
    box.innerHTML = `<span class="ok">Imported ${res.imported || 0} cookie(s) into "${esc(name)}".</span>`;
    toast(`Imported ${res.imported || 0} cookie(s) into "${name}".`, "success");
  } catch (err) {
    box.innerHTML = `<span class="err">Import failed: ${esc(err.message || err)}</span>`;
    toast("Cookie import failed: " + (err.message || err), "error");
  }
});

/* ---------------- Warm-up modal ---------------- */
let _warmupProfile = null;
let _warmupScenarios = [];
let _warmupPoll = null;

async function openWarmup(name) {
  _warmupProfile = name || null;
  $("warmup-title").textContent = name || "Warm up";
  $("warmup-status").innerHTML = `<div class="ps-empty">Loading…</div>`;
  openModal("modal-warmup");
  try {
    const [scenarios, profiles] = await Promise.all([
      api.warmupScenarios(), loadPickerProfiles()]);
    _warmupScenarios = scenarios;
    $("warmup-scenario").innerHTML = scenarios.map(s =>
      `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join("");
    $("warmup-profile").innerHTML = (profiles || []).map(p =>
      `<option value="${esc(p.name)}"${pickerBusy(p) ? " disabled" : ""}>${esc(p.name)} [${esc(p.engine || "camoufox")}]${pickerBusy(p) ? " (running)" : ""}</option>`).join("");
    if (name) $("warmup-profile").value = name;
    updateWarmupDesc();
    $("warmup-status").innerHTML = "";
  } catch (e) {
    $("warmup-status").innerHTML =
      `<div class="ps-empty">Failed to load: ${esc(e.message || e)}</div>`;
  }
}
function updateWarmupDesc() {
  const s = _warmupScenarios.find(x => x.id === $("warmup-scenario").value);
  $("warmup-scenario-desc").textContent = s ? s.description : "";
}
if ($("warmup-scenario")) $("warmup-scenario").addEventListener("change", updateWarmupDesc);
if ($("nav-warmup")) $("nav-warmup").addEventListener("click", () => openWarmup(null));

function renderWarmupResult(st) {
  const box = $("warmup-status");
  if (!st || st.status === "running") {
    box.innerHTML = `<div class="ps-empty">Warm-up <b>running</b>… (headless browsing; result appears here)</div>`;
    return;
  }
  const r = st.result || {};
  const lines = [
    `<b>${r.success ? "Done" : "Finished with errors"}</b> — ${esc(r.scenario_name || r.scenario || "")}`,
    `Steps: ${r.steps_ok}/${r.steps_executed} ok · ${r.duration_sec}s · ${r.headless ? "headless" : "visible"}`,
    `Backdated history seeded: ${r.history_seeded || 0} visit(s)`,
  ];
  for (const w of (r.warnings || [])) lines.push("⚠ " + esc(w));
  for (const e of (r.errors || [])) lines.push("✗ " + esc(e));
  box.innerHTML = `<div class="ps-empty" style="text-align:left">${lines.join("<br>")}</div>`;
}

if ($("form-warmup")) $("form-warmup").addEventListener("submit", async (e) => {
  e.preventDefault();
  const name = $("warmup-profile").value || _warmupProfile;
  const scenario = $("warmup-scenario").value;
  const box = $("warmup-status");
  if (!name) { toast("Pick a profile.", "error"); return; }
  box.innerHTML = `<div class="ps-empty">Warm-up starting…</div>`;
  try {
    await api.warmupRun(name, scenario,
      $("warmup-headless").value === "1",
      $("warmup-seed-history").checked);
    toast(`Warm-up started for "${name}".`, "success");
    // Poll status and surface the real result (E14: was
    // fire-and-forget with "check the server log").
    clearInterval(_warmupPoll);
    renderWarmupResult({ status: "running" });
    _warmupPoll = setInterval(async () => {
      try {
        const st = await api.warmupStatus(name, scenario);
        renderWarmupResult(st);
        if (st.status !== "running") {
          clearInterval(_warmupPoll);
          refreshProfiles();
        }
      } catch (e) {
        clearInterval(_warmupPoll);
        // L5: do not leave "running…" up forever on a failed poll.
        box.innerHTML = `<div class="ps-empty">Warm-up status check failed: ${esc(e.message || e)} — the warm-up may still be running; reopen to check again.</div>`;
      }
    }, 3000);
  } catch (err) {
    box.innerHTML = `<span class="err">Warm-up failed to start: ${esc(err.message || err)}</span>`;
    toast("Warm-up failed to start: " + (err.message || err), "error");
  }
});

/* ---------------- Health modal ---------------- */

// ================= Edit Profile =================
async function openEdit(name, startTab) {
  const _editGen = (window.__editGen = (window.__editGen || 0) + 1);
  $("edit-title").textContent = name;
  $("edit-name").value = name;
  // reset tabs (or jump to requested tab for menu shortcuts)
  const tab = startTab || "general";
  document.querySelectorAll("#edit-tabs .ps-tab").forEach(t =>
    t.classList.toggle("active", t.dataset.tab === tab));
  document.querySelectorAll("#form-edit .ps-tabpane").forEach(pn =>
    pn.classList.toggle("active", pn.dataset.pane === tab));
  $("edit-overview").innerHTML = `<div class="ps-empty">Loading&hellip;</div>`;
  openModal("modal-edit");
  try {
    const prof = await api.getProfile(name);
    if (_editGen !== window.__editGen) return;  // newer open owns the form
    fillEditForm(prof);
    renderExtensionsList(name);
  } catch (e) {
    if (_editGen !== window.__editGen) return;
    toast(`Failed to load "${name}": ${e.message || e}`, "error");
    $("modal-edit").hidden = true;
  }
}

function fillEditForm(prof) {
  const fp = prof.fingerprint || {};
  // General tab (AdsPower-style).
  $("edit-display-name").value = prof.name || "";
  $("edit-browser").value = prof.engine || "camoufox";
  const osVal = fp.os || prof.os || "windows";
  document.querySelectorAll("#edit-os-pills .ps-os-pill").forEach(x =>
    x.classList.toggle("active", x.dataset.val === osVal));
  $("edit-remark").value = prof.remark || "";
  $("edit-client-tag").value = prof.client_tag || "";
  $("edit-multi-tags").value = (prof.tags || []).join(", ");
  setHtml("edit-multi-tags-list", (prof.tags || []).map(t =>
    `<span class="ps-tag">🏷 ${esc(t)}</span>`).join(" "));
  $("edit-humanize").value =
    (prof.fingerprint && prof.fingerprint.humanize === true) ? "1"
    : (prof.fingerprint && prof.fingerprint.humanize === false) ? "0" : "";
  $("edit-cookie").value = prof.cookie_json || "";
  updateEditCounters();
  updateKernelNote();
  // group
  const gsel = $("edit-group");
  gsel.innerHTML = `<option value="">Ungrouped</option>` +
    state.groups.map(g =>
      `<option value="${esc(g.name)}">${esc(g.name)}</option>`).join("");
  if (prof.group_name
      && ![...gsel.options].some(o => o.value === prof.group_name)) {
    // M8: group list failed/stale — keep the profile's real group
    // selectable so saving another change cannot ungroup it.
    const opt = document.createElement("option");
    opt.value = prof.group_name;
    opt.textContent = prof.group_name + " (current)";
    gsel.appendChild(opt);
  }
  gsel.value = prof.group_name || "";
  // proxy
  loadProxyOptions("edit-proxy").then(() => {
    if ($("edit-name").value !== prof.name) return;  // stale fill
    const px = fp.proxy || {};
    const sel = $("edit-proxy");
    const cur = px.name || "";
    if (cur && ![...sel.options].some(o => o.value === cur)) {
      const opt = document.createElement("option");
      opt.value = cur; opt.textContent = cur + " (attached)";
      sel.appendChild(opt);
    }
    sel.value = cur;
    // Patch ONLY the proxy key of the snapshot — re-snapshotting the
    // whole form here silently adopted any edit made meanwhile.
    if (window.__editInitial)
      window.__editInitial.proxy_name = collectEditPayload().proxy_name;
  });
  // reset proxy tabs to Custom mode (AdsPower default)
  document.querySelectorAll("#edit-proxy-mode .ps-seg-btn").forEach(b =>
    b.classList.toggle("active", b.dataset.val === "custom"));
  $("edit-proxy-saved").hidden = true;
  $("edit-proxy-custom").hidden = false;
  $("edit-px-type").value = "";
  $("edit-px-host").value = "";
  $("edit-px-port").value = "";
  $("edit-px-user").value = "";
  $("edit-px-pass").value = "";
  $("edit-px-name").value = "";
  $("edit-px-result").textContent = "";
  if ($("edit-px-result-saved")) $("edit-px-result-saved").textContent = "";
  if ($("edit-px-ipchecker")) $("edit-px-ipchecker").value = "ip2location";
  if ($("edit-px-changeurl")) $("edit-px-changeurl").value = "";
  if ($("ext-file")) $("ext-file").value = "";
  // Show the profile's CURRENT proxy. A custom proxy lives only in
  // these fields (it has no saved-list name), so without this fill the
  // dialog wrongly suggests the profile has no proxy at all.
  const curPx = fp.proxy || {};
  if (curPx.host) {
    $("edit-px-type").value = curPx.type || "";
    $("edit-px-host").value = curPx.host || "";
    $("edit-px-port").value = curPx.port || "";
    $("edit-px-user").value = curPx.username || "";
    $("edit-px-pass").value = curPx.password || "";
    $("edit-px-name").value = curPx.name || "";
    if ($("edit-px-ipchecker") && curPx.ip_checker)
      $("edit-px-ipchecker").value = curPx.ip_checker;
    if ($("edit-px-changeurl")) $("edit-px-changeurl").value = curPx.change_ip_url || "";
  } else if (curPx.name) {
    // Saved proxy: show the Saved tab so the dropdown selection (set
    // by loadProxyOptions above) is what the user actually sees.
    document.querySelectorAll("#edit-proxy-mode .ps-seg-btn").forEach(b =>
      b.classList.toggle("active", b.dataset.val === "saved"));
    $("edit-proxy-saved").hidden = false;
    $("edit-proxy-custom").hidden = true;
  }
  // fingerprint
  $("edit-tz").value = fp.timezone || "";
  $("edit-locale").value = fp.locale || "";
  $("edit-ua").value = fp.user_agent || "";
  window.__editUaDirty = false;
  $("edit-platform").value = fp.platform || "";
  // fingerprint pills (AdsPower-style)
  const setPill = (id, val, def) => {
    const target = val || def;
    document.querySelectorAll(`#${id} .ps-pill`).forEach(p =>
      p.classList.toggle("active", p.dataset.val === target));
  };
  setPill("edit-webrtc", fp.webrtc_mode, "proxy");
  setPill("edit-tz-mode", fp.timezone_mode, "ip");
  setPill("edit-loc-mode", fp.location_mode, "ip");
  const locPerm = fp.location_perm || "ask";
  document.querySelectorAll('input[name="edit-loc-perm"]').forEach(r =>
    r.checked = r.value === locPerm);
  setPill("edit-lang-mode", fp.language_mode, "ip");
  setPill("edit-displang-mode", fp.display_lang_mode, "based");
  setPill("edit-screen-mode", fp.screen_mode, "predefined");
  setPill("edit-fonts-mode", fp.fonts_mode, "default");
  setPill("edit-webgl-mode", fp.webgl_mode, "custom");
  setPill("edit-webgpu-mode", fp.webgpu_mode, "based");
  $("edit-tz").hidden = (fp.timezone_mode || "ip") !== "custom";
  $("edit-locale").hidden = (fp.language_mode || "ip") !== "custom";
  // fingerprint toggles
  const setToggle = (val, on) => {
    const el = document.querySelector(`#modal-edit .ps-toggle[data-val="${val}"]`);
    if (el) {
      el.classList.toggle("on", !!on);
      el.setAttribute("aria-checked", !!on);
    }
  };
  // Noise defaults match presented identity (Phase 2 / E4):
  // canvas unset = on, webgl/audio unset = off. The three
  // not-applied toggles show their stored value only.
  setToggle("canvas", fp.noise_canvas !== false);
  setToggle("webgl", fp.noise_webgl === true);
  setToggle("audio", fp.noise_audio === true);
  setToggle("mediadevice", fp.noise_mediadevice === true);
  setToggle("clientrects", fp.noise_clientrects === true);
  setToggle("speech", fp.noise_speech === true);
  // Advanced tab.
  $("edit-ext-mode").value = fp.ext_mode || "team";
  setPill("edit-sync-mode", fp.sync_mode, "global");
  setPill("edit-bsettings-mode", fp.bsettings_mode, "global");
  setToggle("random_fp", fp.random_fingerprint === true);
  $("edit-fp-advanced").hidden = true;
  $("edit-fp-more").textContent = "Show more ∨";
  // Custom-mode value inputs + visibility sync.
  const geo = fp.geolocation || {};
  $("edit-lat").value = geo.latitude ?? "";
  $("edit-lng").value = geo.longitude ?? "";
  $("edit-loc-custom").hidden = (fp.location_mode || "ip") !== "custom";
  $("edit-display-locale").value = fp.display_locale || "";
  $("edit-display-locale").hidden =
    (fp.display_lang_mode || "based") !== "custom";
  $("edit-fonts").value = (fp.fonts || []).join("\n");
  $("edit-fonts").hidden = (fp.fonts_mode || "default") !== "custom";
  const _screenCustom = (fp.screen_mode || "predefined") === "custom";
  $("edit-screen-custom").hidden = !_screenCustom;
  $("edit-screen-preset").hidden = _screenCustom;
  const _setTgl = (id, on) => { const el = $(id); if (el) {
    el.classList.toggle("on", on);
    el.setAttribute("aria-checked", on); } };
  if ($("edit-dns-mode")) $("edit-dns-mode").value = fp.dns_mode || "auto";
  _setTgl("edit-restore-tabs", fp.restore_tabs !== false);
  _setTgl("edit-hw-accel", fp.hardware_acceleration !== false);
  // Unknown WebGL vendor: keep it as an option instead of blanking.
  if (fp.webgl_vendor
      && ![...$("edit-webgl-vendor").options].some(
          o => o.value === fp.webgl_vendor)) {
    const opt = document.createElement("option");
    opt.value = fp.webgl_vendor; opt.textContent = fp.webgl_vendor;
    $("edit-webgl-vendor").appendChild(opt);
  }
  // platform tab
  $("edit-platform-acct").value = prof.platform_acct || "";
  $("edit-platform-acct").hidden = !prof.platform_acct;
  renderPlatformList();
  $("edit-startup-urls").value = (prof.startup_urls || []).join("\n");
  $("edit-hw").value = fp.hardware_concurrency ?? "";
  $("edit-mem").value = fp.device_memory ?? "";
  $("edit-sw").value = fp.screen_width ?? "";
  $("edit-sh").value = fp.screen_height ?? "";
  const presetVal = `${fp.screen_width}x${fp.screen_height}`;
  const presetEl = $("edit-screen-preset");
  if (presetEl) presetEl.value =
    [...presetEl.options].some(o => o.value === presetVal)
      ? presetVal : "ua";
  $("edit-webgl-vendor").value = fp.webgl_vendor || "";
  $("edit-webgl-renderer").value = fp.webgl_renderer || "";
  // Overview: presented identity, honestly labelled (Phase 2
  // A6/E4/E5). Values come from the detail payload (pin overlay
  // for Camoufox, effective locale/timezone, installed version,
  // launch identity health); unwired surfaces say "Not applied";
  // no fabricated noise seeds.
  const modeLabel = (mode, labels) => labels[mode] || mode || "—";
  const isCamoufox = (prof.engine || "camoufox") !== "patchright";
  const eff = prof.effective || {};
  const health = prof.identity_health;
  const noiseRow = (val, applied) => !applied ? "Not applied"
    : (val ? "Noise" : "Real");
  const rows = [
    ["Browser", prof.browser_version
      || (isCamoufox ? "Firefox (Camoufox)" : "Chromium")],
    ["User-Agent", fp.user_agent || "—"],
    ["Identity check", health
      ? (health.status === "ok" ? "OK (readback matches)"
         : `${health.status}: ${Object.keys(health.drift || {}).join(", ")}`)
      : "Not launched yet this session"],
    ["WebRTC", modeLabel(fp.webrtc_mode || "proxy",
      {forward: "Forward via proxy", replace: "Replace with proxy IP",
       real: "Real (can leak behind proxy)", disabled: "Disabled",
       proxy: "Proxy UDP only"})],
    ["Timezone", (fp.timezone_mode || "ip") === "ip"
      ? `Based on IP (${eff.timezone || fp.timezone || "—"})`
      : modeLabel(fp.timezone_mode,
          {real: "Real (host zone)", custom: fp.timezone || "Custom"})],
    ["Location", `[${fp.location_perm === "allow" ? "Always allow" : "Ask"}] `
      + modeLabel(fp.location_mode || "ip",
          {ip: "Based on IP",
           custom: (geo.latitude != null && geo.longitude != null)
             ? `${geo.latitude}, ${geo.longitude}` : "Custom",
           block: "Block"})],
    ["Language", (fp.language_mode || "ip") === "ip"
      ? `Based on IP (${eff.locale || fp.locale || "—"})`
      : (fp.locale || "Custom")],
    ["Display language", modeLabel(fp.display_lang_mode || "based",
      {based: "Based on Language", real: isCamoufox
          ? "Real (follows language on Camoufox)" : "Real (host)",
       custom: fp.display_locale || "Custom"})],
    ["Screen Resolution", (fp.screen_width && fp.screen_height)
      ? `${fp.screen_width}×${fp.screen_height}`
        + (isCamoufox && prof.pinned_identity ? " (pinned)" : "")
      : "—"],
    ["Fonts", isCamoufox
      ? (prof.pinned_identity ? "Pinned font set" : "Pin drawn on first launch")
      : "Persona list (font-check); host glyphs"],
    ["Canvas", isCamoufox ? "Pin-driven noise"
      : noiseRow(fp.noise_canvas !== false, true)],
    ["WebGL Image", isCamoufox ? "Pin-driven"
      : noiseRow(fp.noise_webgl === true, true)],
    ["AudioContext", isCamoufox ? "Pin-driven"
      : noiseRow(fp.noise_audio === true, true)],
    ["Media device", "Not applied"],
    ["ClientRects", "Not applied"],
    ["SpeechVoices", isCamoufox ? "Pin-driven voices" : "Not applied"],
    ["WebGL metadata", fp.webgl_mode === "real" && !isCamoufox
      ? "Real (host GPU)"
      : (`${fp.webgl_vendor || ""} ${fp.webgl_renderer || ""}`.trim() || "—")],
    ["WebGPU", isCamoufox ? "Pin-driven"
      : modeLabel(fp.webgpu_mode || "based",
          {based: "Based on WebGL", real: "Real", disabled: "Disabled"})],
    ["CPU", fp.hardware_concurrency ? `${fp.hardware_concurrency} cores` : "—"],
    ["RAM", isCamoufox ? "Not presented (Firefox)"
      : (fp.device_memory
          ? `${Math.min(fp.device_memory, 8)} GB presented`
            + (fp.device_memory > 8 ? ` (stored ${fp.device_memory}, Chrome caps at 8)` : "")
          : "—")],
    ["Random fingerprint", fp.random_fingerprint
      ? "On — fresh fingerprint each launch (stored base shown)"
      : "Off"],
    ["Proxy", fp.proxy ? (fp.proxy.name || `${fp.proxy.host}:${fp.proxy.port}`) : "Direct"],
  ];
  for (const w of (prof.validator_hard_failures || [])) {
    rows.push(["Blocked", `${w.check}: ${w.detail}`]);
  }
  for (const w of (prof.validator_warnings || [])) {
    rows.push(["Warning", `${w.check}: ${w.detail}`]);
  }
  for (const note of (prof.identity_notes || [])) {
    rows.push(["Note", note]);
  }
  $("edit-overview").innerHTML = rows.map(([k, v]) =>
    `<div class="ps-ov-row"><span class="k">${esc(k)}</span><span class="v" title="${esc(String(v))}">${esc(String(v))}</span></div>`).join("");
  // Scope labels next to mode controls (server-sent, Phase 2 / E4).
  const scopes = prof.mode_field_scopes || {};
  // L4: edit hints only (create form has its own), and an absent
  // scope restores the static default instead of leaving the
  // previous profile's text.
  document.querySelectorAll("#modal-edit [data-scope-for]").forEach(el => {
    if (el.dataset.defaultScope === undefined)
      el.dataset.defaultScope = el.textContent;
    el.textContent = scopes[el.dataset.scopeFor] || el.dataset.defaultScope;
  });
  // Snapshot for changed-fields-only submit (A10): opening and
  // saving the dialog must not materialize defaults or reset
  // untouched fields.
  window.__editInitial = collectEditPayload();
  window.__editOverviewRows = rows;
}

function collectEditPayload() {
  const num = id => { const v = $(id).value.trim(); return v === "" ? null : parseInt(v, 10); };
  const customProxy = !$("edit-proxy-custom").hidden;
  let proxy_name = $("edit-proxy").value;
  let custom_proxy = null;
  if (customProxy) {
    const host = $("edit-px-host").value.trim();
    const port = parseInt($("edit-px-port").value, 10);
    const ptype = $("edit-px-type").value;
    if (ptype && host && port >= 1 && port <= 65535) {
      const saveName = $("edit-px-name").value.trim();
      custom_proxy = {
        type: ptype, host, port,
        username: $("edit-px-user").value.trim() || null,
        password: $("edit-px-pass").value || null,
        save_name: saveName || null,
        ip_checker: $("edit-px-ipchecker").value || null,
        change_ip_url: $("edit-px-changeurl").value.trim() || null,
      };
      proxy_name = null;
    } else {
      // Custom tab: never fall through to the hidden saved dropdown.
      // Half-filled states are validation errors in submitEdit.
      proxy_name = null;
    }
  }
  // Screen: predefined preset actually selects the size (A10);
  // "Based on User-Agent" keeps the stored size (send nothing).
  let screen_width = num("edit-sw");
  let screen_height = num("edit-sh");
  if (editPillVal("edit-screen-mode") === "predefined") {
    const preset = $("edit-screen-preset")?.value || "ua";
    if (preset !== "ua") {
      const [w, h] = preset.split("x").map(Number);
      screen_width = w; screen_height = h;
    } else {
      // "Based on User-Agent": keep the stored size (edit-sw/sh hold
      // it) instead of nulling it in the diff.
      screen_width = num("edit-sw");
      screen_height = num("edit-sh");
    }
  }
  return {
    name: $("edit-display-name").value.trim(),
    client_tag: $("edit-client-tag").value.trim().slice(0, 100) || null,
    remark: $("edit-remark").value.trim().slice(0, 2000) || null,
    humanize: $("edit-humanize").value === "" ? null
      : $("edit-humanize").value === "1",
    os: editOsVal(),
    engine: $("edit-browser").value,
    cookie_json: $("edit-cookie").value.trim() || null,
    proxy_name: proxy_name,
    custom_proxy: custom_proxy,
    group_name: $("edit-group").value || null,
    // L3: like create (and display_locale/fonts below), a non-custom
    // mode sends null — the hidden field's stale value must not be
    // stored against a "Based on IP" display.
    timezone: editPillVal("edit-tz-mode") === "custom"
      ? ($("edit-tz").value.trim() || null) : null,
    timezone_mode: editPillVal("edit-tz-mode"),
    locale: editPillVal("edit-lang-mode") === "custom"
      ? ($("edit-locale").value.trim() || null) : null,
    language_mode: editPillVal("edit-lang-mode"),
    user_agent: $("edit-ua").value.trim() || null,
    platform: $("edit-platform").value.trim() || null,
    webrtc_mode: editPillVal("edit-webrtc"),
    location_mode: editPillVal("edit-loc-mode"),
    location_perm: (document.querySelector('input[name="edit-loc-perm"]:checked') || {}).value || "ask",
    display_lang_mode: editPillVal("edit-displang-mode"),
    screen_mode: editPillVal("edit-screen-mode"),
    fonts_mode: editPillVal("edit-fonts-mode"),
    webgl_mode: editPillVal("edit-webgl-mode"),
    webgpu_mode: editPillVal("edit-webgpu-mode"),
    noise_canvas: editToggleOn("canvas"),
    noise_webgl: editToggleOn("webgl"),
    noise_audio: editToggleOn("audio"),
    noise_mediadevice: editToggleOn("mediadevice"),
    noise_clientrects: editToggleOn("clientrects"),
    noise_speech: editToggleOn("speech"),
    ext_mode: $("edit-ext-mode").value || null,
    sync_mode: editPillVal("edit-sync-mode"),
    bsettings_mode: editPillVal("edit-bsettings-mode"),
    random_fingerprint: editToggleOn("random_fp"),
    webgl_vendor: $("edit-webgl-vendor").value.trim() || null,
    webgl_renderer: $("edit-webgl-renderer").value.trim() || null,
    hardware_concurrency: num("edit-hw"),
    device_memory: num("edit-mem"),
    screen_width: screen_width,
    screen_height: screen_height,
    tags: $("edit-multi-tags").value.split(",")
      .map(t => t.trim()).filter(Boolean),
    dns_mode: $("edit-dns-mode") ? ($("edit-dns-mode").value || "auto") : "auto",
    restore_tabs: $("edit-restore-tabs").classList.contains("on"),
    hardware_acceleration: $("edit-hw-accel").classList.contains("on"),
    display_locale: editPillVal("edit-displang-mode") === "custom"
      ? ($("edit-display-locale").value.trim() || null) : null,
    fonts: editPillVal("edit-fonts-mode") === "custom"
      ? $("edit-fonts").value.split("\n").map(x => x.trim()).filter(Boolean)
      : null,
    latitude: editPillVal("edit-loc-mode") === "custom"
      ? numOrNull($("edit-lat").value) : null,
    longitude: editPillVal("edit-loc-mode") === "custom"
      ? numOrNull($("edit-lng").value) : null,
    platform_acct: $("edit-platform-acct").value || null,
    startup_urls: $("edit-startup-urls").value.split("\n")
      .map(s => s.trim()).filter(Boolean),
  };
}

function refreshEditOverview() {
  const base = window.__editOverviewRows;
  const box = $("edit-overview");
  if (!base || !box || $("modal-edit").hidden) return;
  let c;
  try { c = collectEditPayload(); } catch { return; }
  const patch = {
    "Browser": c.engine === "patchright" ? "Chromium" : "Firefox (Camoufox)",
    "User-Agent": c.user_agent || "—",
    "WebRTC": { forward: "Forward via proxy", replace: "Replace with proxy IP",
      real: "Real (can leak behind proxy)", disabled: "Disabled",
      proxy: "Proxy UDP only" }[c.webrtc_mode] || c.webrtc_mode || "—",
    "Timezone": c.timezone_mode === "ip" ? "Based on IP"
      : c.timezone_mode === "custom" ? (c.timezone || "Custom (empty)")
      : c.timezone_mode === "real" ? "Real (host zone)" : (c.timezone_mode || "—"),
    "Location": (c.location_mode === "custom"
        ? `${c.latitude ?? "?"}, ${c.longitude ?? "?"}`
        : c.location_mode === "block" ? "Block" : "Based on IP"),
    "Language": c.language_mode === "ip" ? "Based on IP"
      : c.language_mode === "custom" ? (c.locale || "Custom (empty)")
      : (c.language_mode || "—"),
    "Display language": c.display_lang_mode === "custom"
      ? (c.display_locale || "Custom (empty)")
      : c.display_lang_mode === "real" ? "Real" : "Based on Language",
    "Screen Resolution": (c.screen_width && c.screen_height)
      ? `${c.screen_width}×${c.screen_height}` : "—",
    "CPU": c.hardware_concurrency ? `${c.hardware_concurrency} cores` : "—",
    "Random fingerprint": c.random_fingerprint
      ? "On — fresh fingerprint each launch (stored base shown)" : "Off",
    "Proxy": c.custom_proxy
      ? `${c.custom_proxy.type} ${c.custom_proxy.host}:${c.custom_proxy.port}`
      : (c.proxy_name || "Direct"),
  };
  const rows = base.map(([k, v]) => [k, k in patch ? patch[k] : v]);
  box.innerHTML = rows.map(([k, v]) =>
    `<div class="ps-ov-row"><span class="k">${esc(k)}</span><span class="v" title="${esc(String(v))}">${esc(String(v))}</span></div>`).join("");
}
document.addEventListener("input", (e) => {
  if (e.target.closest && e.target.closest("#modal-edit")) refreshEditOverview();
});
document.addEventListener("change", (e) => {
  if (e.target.closest && e.target.closest("#modal-edit")) refreshEditOverview();
});
document.addEventListener("click", (e) => {
  if (e.target.closest
      && e.target.closest("#modal-edit .ps-pill, #modal-edit .ps-toggle,"
        + " #modal-edit .ps-seg-btn, #modal-edit .ps-os-pill"))
    setTimeout(refreshEditOverview, 0);
});

async function submitEdit(e) {
  e.preventDefault();
  const nameEl = $("edit-display-name");
  if (!nameEl.value.trim()) {
    // Name lives on the General pane — bring it into view before marking.
    document.querySelectorAll("#edit-tabs .ps-tab").forEach(x =>
      x.classList.toggle("active", x.dataset.tab === "general"));
    document.querySelectorAll("#form-edit .ps-tabpane").forEach(pn =>
      pn.classList.toggle("active", pn.dataset.pane === "general"));
    markInvalid(nameEl, "Profile name is required.");
    return;
  }
  const name = $("edit-name").value;
  if (["android", "ios"].includes(editOsVal())) {
    toast("Android/iOS profiles are not supported yet — choose Windows, macOS or Linux", "error");
    return;
  }
  // E3: a half-filled custom proxy is a validation error, never a
  // silent detach (it used to fall through to the saved dropdown).
  if (!$("edit-proxy-custom").hidden) {
    const _t = $("edit-px-type").value;
    const _h = $("edit-px-host").value.trim();
    const _port = parseInt($("edit-px-port").value, 10);
    const _filled = _h || $("edit-px-port").value.trim()
      || $("edit-px-user").value.trim();
    if (!_t && _filled) {
      toast("Proxy host/port filled but type is \"No Proxy\" — pick a proxy type, or clear the fields to detach.", "error");
      return;
    }
    if (_t && (!_h || !(_port >= 1 && _port <= 65535))) {
      toast("Custom proxy needs a host and a valid port (1-65535).", "error");
      return;
    }
  }
  if (editPillVal("edit-tz-mode") === "custom" && !$("edit-tz").value.trim()) {
    toast("Custom timezone is empty", "error"); return;
  }
  if (editPillVal("edit-lang-mode") === "custom" && !$("edit-locale").value.trim()) {
    toast("Custom language is empty", "error"); return;
  }
  if (editPillVal("edit-displang-mode") === "custom"
      && !$("edit-display-locale").value.trim()) {
    toast("Custom display language is empty", "error"); return;
  }
  if (editPillVal("edit-fonts-mode") === "custom"
      && !$("edit-fonts").value.split("\n").map(x => x.trim()).filter(Boolean).length) {
    toast("Custom fonts list is empty — add fonts or choose Default", "error");
    return;
  }
  if (editPillVal("edit-loc-mode") === "custom") {
    const la = numOrNull($("edit-lat").value), lo = numOrNull($("edit-lng").value);
    if (la === null || lo === null || la < -90 || la > 90 || lo < -180 || lo > 180) {
      toast("Custom location needs valid latitude (-90..90) and longitude (-180..180)", "error");
      return;
    }
  }
  if (editPillVal("edit-screen-mode") === "custom") {
    const w = parseInt($("edit-sw").value, 10), h = parseInt($("edit-sh").value, 10);
    if (!(w > 0) || !(h > 0)) {
      toast("Custom screen needs width and height", "error"); return;
    }
  }
  // Changed fields only (A10): untouched controls are not sent, so
  // defaults are not materialized and custom viewport/screen/UA
  // survive an open+save. Engine/OS switches are sent (server
  // regenerates the fingerprint coherently on switch).
  const full = collectEditPayload();
  const initial = window.__editInitial || {};
  // Switching Saved -> Custom with blank fields must not silently
  // detach the proxy: intentional detach is Saved tab -> None.
  const _hadProxy = initial.proxy_name || initial.custom_proxy;
  const _hasProxy = full.proxy_name || full.custom_proxy;
  if (_hadProxy && !_hasProxy && !$("edit-proxy-custom").hidden
      && !$("edit-px-type").value && !$("edit-px-host").value.trim()) {
    toast("Custom proxy is blank — fill it, or switch to Saved "
          + "Proxies and choose None (direct) to detach.", "error");
    return;
  }
  const payload = {};
  for (const [key, value] of Object.entries(full)) {
    if (JSON.stringify(value) !== JSON.stringify(initial[key])) {
      payload[key] = value;
    }
  }
  if (Object.keys(payload).length === 0) {
    toast(`No changes for "${name}".`, "success");
    $("modal-edit").hidden = true;
    return;
  }
  if (window.__savingEdit) return;
  window.__savingEdit = true;
  const _saveBtn = e.target.querySelector('[type="submit"]');
  if (_saveBtn) _saveBtn.disabled = true;
  try {
    const res = await api.updateProfile(name, payload);
    toast(res && res.renamed_from
      ? `Profile renamed to "${payload.name}".`
      : `Profile "${name}" updated.`, "success");
    $("modal-edit").hidden = true;
    await refreshProfiles();
  } catch (e2) {
    toast(`Failed to update "${name}": ${e2.message || e2}`, "error");
  } finally {
    window.__savingEdit = false;
    if (_saveBtn) _saveBtn.disabled = false;
  }
}

async function regenFingerprint() {
  const name = $("edit-name").value;
  if (!(await psConfirm({
    title: `Regenerate fingerprint for "${name}"?`,
    body: "The current fingerprint will be replaced. This cannot be undone.",
    confirmLabel: "Regenerate", danger: true,
  }))) return;
  try {    await api.updateProfile(name, { regenerate_fingerprint: true });
    toast("Fingerprint regenerated.", "success");
    const prof = await api.getProfile(name);
    fillEditForm(prof);
    await refreshProfiles();
  } catch (e) {
    toast(`Regeneration failed: ${e.message || e}`, "error");
  }
}

// tab switching handled by document delegation listener above
if ($("form-edit")) $("form-edit").addEventListener("submit", submitEdit);
const brfp = $("btn-regen-fp");
if (brfp) brfp.addEventListener("click", regenFingerprint);
// Edit modal UA shuffle (AdsPower-style).
if ($("edit-ua-shuffle")) $("edit-ua-shuffle").addEventListener("click", async () => {
  const os = editOsVal();
  const engine = $("edit-browser").value || "camoufox";
  const filter = $("edit-ua-filter")?.value || "all";
  const browser = filter !== "all" ? filter
    : (engine === "patchright" ? "chrome" : "firefox");
  try {
    const r = await editUaRequest(os, browser);
    if (!r || editOsVal() !== os) return;
    $("edit-ua").value = r.user_agent;
    window.__editUaDirty = false;
    toast("New User-Agent generated", "success");
  } catch (err) {
    toast("Failed: " + (err.message || err), "error");
  }
});

async function openHealth(name) {
  const gen = (window.__healthGen = (window.__healthGen || 0) + 1);
  $("health-title").textContent = name;
  $("health-body").innerHTML = `<div class="ps-empty">Loading health&hellip;</div>`;
  openModal("modal-health");
  const [hRes, sRes] = await Promise.allSettled(
    [api.health(name), api.sessionStatus(name)]);
  // L10: a slower earlier open must not overwrite a newer one.
  if (gen !== window.__healthGen || $("modal-health").hidden) return;
  let html = "";
  if (sRes.status === "fulfilled") html += renderSessionStatus(sRes.value);
  else html += `<div class="ps-health-sec">Session</div>
    <div class="ps-empty">Session status unavailable: ${esc(sRes.reason?.message || sRes.reason || "")}</div>`;
  if (hRes.status === "fulfilled") html += renderHealth(hRes.value);
  else html += `<div class="ps-empty">Health check failed: ${esc(hRes.reason?.message || hRes.reason || "")}</div>`;
  $("health-body").innerHTML = html;
}

function renderHealth(h) {
  const score = typeof h.score === "number" ? h.score : null;
  const cls = scoreClass(score);
  const consistency = Array.isArray(h.consistency) ? h.consistency : [];
  const passed = consistency.filter(c => c.passed).length;
  const detection = h.detection && typeof h.detection === "object" ? h.detection : {};

  const checksHtml = consistency.length === 0
    ? `<div class="ps-check"><span class="ps-check-ic">?</span><div><div class="ps-check-name">No consistency data</div></div></div>`
    : consistency.map(c => {
      const ok = !!c.passed;
      const nm = esc(c.check || c.name || "check");
      const detail = c.detail ? `<div class="ps-check-detail">${esc(String(c.detail))}</div>` : "";
      return `<div class="ps-check ${ok ? "ok" : "fail"}">
        <span class="ps-check-ic">${ok ? "&#10003;" : "&#10005;"}</span>
        <div><div class="ps-check-name">${nm}</div>${detail}</div></div>`;
    }).join("");

  const detectHtml = Object.keys(detection).length === 0
    ? `<div class="ps-check"><span class="ps-check-ic">?</span><div><div class="ps-check-name">No detection data</div></div></div>`
    : Object.entries(detection).map(([site, d]) => {
      const verdict = String((d && (d.verdict || d.status || d.result)) || "unknown").toLowerCase();
      const vcls = verdict.includes("clean") ? "clean"
        : verdict.includes("suspicious") ? "suspicious"
        : (verdict.includes("bot") || verdict.includes("lie")) ? "bot" : "unknown";
      const noteBits = [];
      if (d && d.signals) noteBits.push("signals: " + JSON.stringify(d.signals));
      if (d && d.page_reached === false) noteBits.push("page not reached");
      if (d && d.reason) noteBits.push(String(d.reason));
      if (d && d.detail) noteBits.push(String(d.detail));
      return `<div class="ps-detect-card">
        <div class="ps-detect-name">${esc(site)}</div>
        <div class="ps-detect-verdict ${vcls}">${esc(verdict)}</div>
        ${noteBits.length ? `<div class="ps-detect-note">${esc(noteBits.join(" · "))}</div>` : ""}
      </div>`;
    }).join("");

  return `
    <div class="ps-health-score-wrap">
      <div class="ps-health-score ${cls}">${score == null ? "?" : score}</div>
      <div class="ps-health-meta">
        <div>Consistency: <b>${passed}/${consistency.length}</b> checks passed</div>
        <div>Detection verdicts below</div>
      </div>
    </div>
    <div class="ps-health-sec">Consistency</div>
    <div class="ps-check-list">${checksHtml}</div>
    <div class="ps-health-sec">Detection</div>
    <div class="ps-detect-grid">${detectHtml}</div>`;
}

/* ---------------- Top bar wiring ---------------- */
if ($("btn-new")) $("btn-new").addEventListener("click", () => showView("new-profile"));

// Browser download manager (AdsPower-style).
async function openDownloads() {
  openModal("modal-downloads");
  const list = $("dl-list");
  const render = async () => {
    list.innerHTML = `<div class="ps-empty">Checking…</div>`;
    try {
      const st = await api.get("/api/browsers/status");
      list.innerHTML = Object.entries(st).map(([key, b]) => `
        <div class="ps-field" style="border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:8px">
          <div style="display:flex;justify-content:space-between;align-items:center">
            <strong>${esc(b.name)}${b.version ? ` <span class="ps-hint">v${esc(String(b.version))}</span>` : ""}</strong>
            ${b.installed
              ? `<span class="ps-tag">✓ Installed</span>`
              : `<button class="ps-btn primary sm" data-dl="${esc(key)}">⬇ Install</button>`}
          </div>
          ${b.installed ? "" : `<p class="ps-hint" style="margin:8px 0 0">Not installed. Click Install to download now, or it will auto-download on first launch.</p>`}
        </div>`).join("");
      list.querySelectorAll("[data-dl]").forEach(btn => {
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          btn.textContent = "Downloading…";
          try {
            await req("POST", `/api/browsers/download/${btn.dataset.dl}`);
            toast("Download started. This may take a few minutes.", "success");
            // Poll status.
            const poll = setInterval(async () => {
              try {
                const st2 = await api.get("/api/browsers/status");
                if (st2[btn.dataset.dl] && st2[btn.dataset.dl].installed) {
                  clearInterval(poll);
                  render();
                }
              } catch {}
            }, 5000);
            setTimeout(() => clearInterval(poll), 600000);
          } catch (e) {
            toast(`Download failed: ${e.message || e}`, "error");
            btn.disabled = false;
            btn.textContent = "⬇ Install";
          }
        });
      });
    } catch (e) {
      list.innerHTML = `<div class="ps-empty">Failed: ${esc(e.message || e)}</div>`;
    }
  };
  render();
}
const bdl = $("btn-downloads");
if (bdl) bdl.addEventListener("click", openDownloads);
if ($("nav-profiles")) $("nav-profiles").addEventListener("click", () => showView("profiles"));
if ($("nav-analytics")) $("nav-analytics").addEventListener("click", () => showView("analytics"));
if ($("nav-scraper")) $("nav-scraper").addEventListener("click", () => showView("scraper"));
if ($("nav-sync")) $("nav-sync").addEventListener("click", () => openSync());
if ($("nav-prefs")) $("nav-prefs").addEventListener("click", () => openPrefs());
if ($("nav-bulk")) $("nav-bulk").addEventListener("click", () => {
  $("bulk-result").hidden = true;
  $("bulk-result").innerHTML = "";
  openModal("modal-bulk");
});
if ($("nav-import")) $("nav-import").addEventListener("click", () => {
  $("migrate-result").hidden = true;
  $("migrate-result").innerHTML = "";
  openModal("modal-migrate");
});
if ($("nav-trash")) $("nav-trash").addEventListener("click", () => {
  renderTrash();
  openModal("modal-trash");
});
if ($("btn-trash-purge-old")) $("btn-trash-purge-old").addEventListener("click", async () => {
  if (!(await psConfirm({
    title: "Purge profiles trashed over 30 days ago?",
    body: "They will be deleted permanently. This cannot be undone.",
    confirmLabel: "Purge", danger: true,
  }))) return;
  try {
    const r = await api.purgeOldTrash();
    toast((r.purged || 0) + " old profile(s) deleted", "success");
    renderTrash();
  } catch (e) { toast("Purge failed: " + (e.message || e), "error"); }
});

// ---- Preferences ----
document.querySelectorAll(".ps-side-foot a.ps-link").forEach(a => {
  if (a.textContent.trim() === "Preferences") {
    a.addEventListener("click", (e) => { e.preventDefault(); openPrefs(); });
  }
});
async function openPrefs() {
  try {
    const data = await api.getPreferences();
    const p = data.preferences || {};
    $("pref-engine").value = p.default_engine || "camoufox";
    $("pref-os").value = p.default_os || "windows";
    $("pref-tz-mode").value = p.default_timezone_mode || "ip";
    $("pref-lang-mode").value = p.default_language_mode || "ip";
    if ($("pref-dns-mode")) $("pref-dns-mode").value = p.default_dns_mode || "auto";
    $("pref-startup-urls").value = (p.default_startup_urls || "").replace(/;/g, "\n");
    const isAdmin = (document.getElementById("user-role") || {}).textContent === "admin";
    if ($("pref-agent-fields")) $("pref-agent-fields").style.display = isAdmin ? "" : "none";
    if ($("pref-agent-upload-dirs")) $("pref-agent-upload-dirs").value = p.agent_upload_dirs || "";
    if ($("pref-agent-upload-exts")) $("pref-agent-upload-exts").value = p.agent_upload_extensions || "";
    if ($("pref-agent-allow-private")) $("pref-agent-allow-private").checked = p.agent_allow_private === "1";
  } catch (e) {
    // M1: never open with stale/default fields — saving would
    // silently overwrite every stored preference with defaults.
    toast("Could not load preferences (" + (e.message || e) +
          ") — not opening, so stored preferences stay untouched.", "error");
    return;
  }
  openModal("modal-prefs");
}
if ($("form-prefs")) $("form-prefs").addEventListener("submit", async (e) => {
  e.preventDefault();
  const urls = $("pref-startup-urls").value.split("\n").map(s => s.trim()).filter(Boolean).join(";");
  try {
    const prefs = {
      default_engine: $("pref-engine").value,
      default_os: $("pref-os").value,
      default_timezone_mode: $("pref-tz-mode").value,
      default_language_mode: $("pref-lang-mode").value,
      default_dns_mode: $("pref-dns-mode") ? $("pref-dns-mode").value : "auto",
      default_startup_urls: urls,
    };
    if ((document.getElementById("user-role") || {}).textContent === "admin") {
      prefs.agent_upload_dirs = $("pref-agent-upload-dirs") ? $("pref-agent-upload-dirs").value : "";
      prefs.agent_upload_extensions = $("pref-agent-upload-exts") ? $("pref-agent-upload-exts").value : "";
      prefs.agent_allow_private = $("pref-agent-allow-private") && $("pref-agent-allow-private").checked ? "1" : "0";
    }
    await api.savePreferences(prefs);
    toast("Preferences saved", "success");
    closeModal($("form-prefs"));
  } catch (err) {
    toast("Preferences save failed: " + (err.message || err), "error");
  }
});

async function renderTrash() {
  const gen = (window.__trashGen = (window.__trashGen || 0) + 1);
  const box = $("trash-list");
  box.innerHTML = '<div class="ps-empty">Loading...</div>';
  try {
    const data = await api.listTrash();
    if (gen !== window.__trashGen) return;  // L10 stale reply
    const items = data.trash || [];
    if (!items.length) { box.innerHTML = '<div class="ps-empty">Trash is empty.</div>'; return; }
    box.innerHTML = items.map(p =>
      '<div class="ps-glist-row"><span class="ps-gname">' + esc(p.name) + '</span>' +
      '<span class="ps-gcount">' + esc(p.engine || "") + '</span>' +
      '<button class="ps-btn ghost sm" data-restore="' + esc(p.name) + '">Restore</button>' +
      '<button class="ps-btn danger sm" data-purge="' + esc(p.name) + '">Delete</button></div>'
    ).join("");
    box.querySelectorAll("[data-restore]").forEach(b => b.addEventListener("click", async () => {
      try {
        await api.restoreTrash(b.dataset.restore);
        toast("Restored: " + b.dataset.restore, "success");
        renderTrash(); refreshProfiles();
      } catch (e) { toast("Restore failed: " + (e.message || e), "error"); }
    }));
    box.querySelectorAll("[data-purge]").forEach(b => b.addEventListener("click", async () => {
      if (!(await psConfirm({
        title: `Permanently delete "${b.dataset.purge}"?`,
        body: "This profile will be deleted from Trash forever. This cannot be undone.",
        confirmLabel: "Delete forever", danger: true,
      }))) return;
      try {
        await api.purgeTrash(b.dataset.purge);
        toast("Deleted", "success");
        renderTrash();
      } catch (e) { toast("Delete failed: " + (e.message || e), "error"); }
    }));
  } catch (e) {
    if (gen !== window.__trashGen) return;
    box.innerHTML = '<div class="ps-empty">Error: ' + esc(String(e.message || e)) + "</div>";
  }
}
if ($("search")) {
  let _searchTimer = null;
  $("search").addEventListener("input", (e) => {
    state.query = e.target.value.trim();
    // Debounced server-side search (fast even with 1000+ profiles).
    clearTimeout(_searchTimer);
    _searchTimer = setTimeout(() => {
      state.page = 1;
      refreshProfiles();
    }, 350);
  });
}

/* ---------------- Groups ---------------- */
if ($("group-filter")) $("group-filter").addEventListener("change", (e) => {
  state.group = e.target.value;
  state.page = 1;
  refreshProfiles();
});
if ($("btn-groups")) $("btn-groups").addEventListener("click", openGroupsModal);

function openGroupsModal() {
  renderGroupsList();
  openModal("modal-groups");
}

function renderGroupsList() {
  const wrap = $("groups-list");
  if (state.groups.length === 0) {
    wrap.innerHTML = `<div class="ps-empty">No groups yet. Create one below.</div>`;
    return;
  }
  wrap.innerHTML = state.groups.map(g => `
    <div class="ps-group-row">
      <span class="ps-tag group">${esc(g.name)}</span>
      <span class="dim">${g.profile_count} profiles</span>
      ${g.remark ? `<span class="dim">${esc(g.remark)}</span>` : ""}
      <span style="flex:1"></span>
      <button class="ps-btn danger sm" data-group-del="${esc(g.name)}">Delete</button>
    </div>`).join("");
  wrap.querySelectorAll("[data-group-del]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const name = btn.dataset.groupDel;
      if (!(await psConfirm({
        title: `Delete group "${name}"?`,
        body: "Its profiles will become ungrouped.",
        confirmLabel: "Delete", danger: true,
      }))) return;
      try {
        await api.deleteGroup(name);
        toast(`Group "${name}" deleted`, "success");
        await refreshGroups();
        await refreshProfiles();
        renderGroupsList();
      } catch (e) { toast("Delete failed: " + (e.message || e), "error"); }
    });
  });
}

async function onGroupCreate(e) {
  e.preventDefault();
  const name = $("group-name").value.trim();
  const remark = $("group-remark").value.trim();
  if (!name) { toast("Group name is required", "error"); return; }
  try {
    await api.createGroup({ name, remark: remark || null });
    toast(`Group "${name}" created`, "success");
    $("group-name").value = "";
    $("group-remark").value = "";
    await refreshGroups();
    renderGroupsList();
  } catch (e) { toast("Create failed: " + (e.message || e), "error"); }
}

/* ---------------- Proxies modal ---------------- */
if ($("nav-proxies")) $("nav-proxies").addEventListener("click", () => {
  renderProxiesList();
  openModal("modal-proxies");
});

// Proxy modal tabs.
document.querySelectorAll("#proxy-tabs .ps-tab").forEach(t => {
  t.addEventListener("click", () => {
    document.querySelectorAll("#proxy-tabs .ps-tab").forEach(x =>
      x.classList.toggle("active", x === t));
    document.querySelectorAll("#modal-proxies .ps-tabpane").forEach(pn =>
      pn.classList.toggle("active", pn.dataset.pane === t.dataset.tab));
  });
});

async function renderProxiesList() {
  const gen = (window.__proxiesGen = (window.__proxiesGen || 0) + 1);
  const wrap = $("proxies-list");
  let proxies = [];
  try { proxies = await api.listProxies(); }
  catch (e) {
    if (gen === window.__proxiesGen)
      wrap.innerHTML = `<div class="ps-empty">Failed to load proxies.</div>`;
    return;
  }
  if (gen !== window.__proxiesGen) return;  // L10 stale reply
  // Worker D: sticky pool health line + per-row pinned indicators.
  try {
    const s = await req("GET", "/api/proxies/pool-stats");
    const hl = $("pool-health-line");
    if (hl) hl.innerHTML = `Sticky pool: <b>${s.healthy}/${s.total}</b> healthy · ` +
      `<span style="color:${s.benched ? "#f59e0b" : "inherit"}">${s.benched} benched</span> · ` +
      `${s.pinned} profiles pinned`;
    const pins = await req("GET", "/api/proxies/pins").catch(() => []);
    if (gen !== window.__proxiesGen) return;  // L10 stale reply
    window._pinMap = {};
    (pins || []).forEach(p => ((window._pinMap[p.proxy_name] = window._pinMap[p.proxy_name] || [])).push(p.profile_name));
  } catch (e) { /* pool stats are informational only */ }
  if (gen !== window.__proxiesGen) return;  // L10 stale reply
  const pinnedBy = (proxyName) => {
    const ps = (window._pinMap || {})[proxyName] || [];
    return ps.length ? `<span class="ps-tag" title="Pinned to: ${esc(ps.join(", "))}">📌 ${ps.length}</span>` : "";
  };
  if (proxies.length === 0) {
    wrap.innerHTML = `<div class="ps-empty">No proxies yet. Add one or bulk-import.</div>`;
    return;
  }
  wrap.innerHTML = `
    <div class="ps-bulk-row" style="margin-bottom:8px">
      <label class="ps-sf-check"><input type="checkbox" id="px-select-all"> Select all</label>
      <button class="ps-btn danger sm" id="px-bulk-del" disabled>Delete selected (<span id="px-sel-count">0</span>)</button>
      <button class="ps-btn ghost sm" id="px-test-all">Test all</button>
    </div>` + proxies.map(p => `
    <div class="ps-group-row" data-proxy="${esc(p.name)}">
      <input type="checkbox" class="px-sel" data-px-sel="${esc(p.name)}">
      <span class="ps-tag">${esc(p.type.toUpperCase())}</span>
      <span class="ps-mono">${esc(p.name)}</span>
      ${pinnedBy(p.name)}
      <span class="dim ps-mono">${esc(p.host)}:${esc(p.port)}</span>
      <span class="px-status dim" data-px-status></span>
      <span style="flex:1"></span>
      <button class="ps-btn ghost sm" data-px-test>Test</button>
      <button class="ps-btn danger sm" data-px-del>Delete</button>
    </div>`).join("");
  const updateSel = () => {
    const n = wrap.querySelectorAll(".px-sel:checked").length;
    setText("px-sel-count", n);
    $("px-bulk-del").disabled = !n;
  };
  wrap.querySelectorAll(".px-sel").forEach(cb =>
    cb.addEventListener("change", updateSel));
  $("px-select-all").addEventListener("change", (e) => {
    wrap.querySelectorAll(".px-sel").forEach(cb => { cb.checked = e.target.checked; });
    updateSel();
  });
  $("px-bulk-del").addEventListener("click", async () => {
    const names = [...wrap.querySelectorAll(".px-sel:checked")].map(cb => cb.dataset.pxSel);
    if (!names.length) return;
    if (!(await psConfirm({
      title: `Delete ${names.length} proxies?`,
      body: "The selected proxies will be removed. This cannot be undone.",
      confirmLabel: "Delete", danger: true,
    }))) return;
    try {
      const d = await api.bulkDeleteProxies(names);
      toast(`Deleted ${d.deleted.length}`, "success");
      if (d.skipped.length) toast(`${d.skipped.length} skipped (in use?)`, "error");
      state.proxies = await api.listProxies();
      renderProxiesList();
      renderStats();
    } catch (e) { toast("Bulk delete failed: " + (e.message || e), "error"); }
  });
  async function testOne(btn) {
    const row = btn.closest("[data-proxy]");
    const name = row.dataset.proxy;
    const st = row.querySelector("[data-px-status]");
    btn.disabled = true;
    st.textContent = "testing…";
    st.className = "px-status dim";
    try {
      const r = await api.testProxy(name);
      if (r.ok && !r.error) {
        const det = r.detected_type ? ` (as ${r.detected_type.toUpperCase()})` : "";
        st.textContent = `✓ ${r.latency_ms}ms${r.exit_ip ? " · " + r.exit_ip : ""}${det}`;
        st.className = "px-status ok";
        if (r.detected_type) st.title = `Works as ${r.detected_type} — consider changing its type`;
      } else if (r.ok) {
        st.textContent = `~ ${r.error || "TCP only"}`;
        st.className = "px-status warn";
        st.title = r.error || "";
      } else {
        st.textContent = `✗ ${r.error || "unreachable"}`;
        st.className = "px-status bad";
        st.title = r.error || "";
      }
    } catch (e) {
      st.textContent = "✗ error: " + (e.message || e).slice(0, 60);
      st.className = "px-status bad";
    }
    btn.disabled = false;
  }
  wrap.querySelectorAll("[data-px-test]").forEach(btn => {
    btn.addEventListener("click", () => testOne(btn));
  });
  $("px-test-all").addEventListener("click", async () => {
    const btns = [...wrap.querySelectorAll("[data-px-test]")];
    for (const b of btns) { await testOne(b); }
  });
  wrap.querySelectorAll("[data-px-del]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const name = btn.closest("[data-proxy]").dataset.proxy;
      if (!(await psConfirm({
        title: `Delete proxy "${name}"?`,
        body: "This cannot be undone.",
        confirmLabel: "Delete", danger: true,
      }))) return;
      try {
        await api.deleteProxy(name);
        toast(`Proxy "${name}" deleted`, "success");
        state.proxies = await api.listProxies();
        renderProxiesList();
        renderStats();
      } catch (e) { toast("Delete failed: " + (e.message || e), "error"); }
    });
  });
}

async function onProxyCreate(e) {
  e.preventDefault();
  const payload = {
    name: $("px-name").value.trim(),
    type: $("px-type").value,
    host: $("px-host").value.trim(),
    port: $("px-port").value.trim(),
    username: $("px-user").value.trim() || null,
    password: $("px-pass").value || null,
  };
  if (!payload.name || !payload.host || !payload.port) {
    toast("Name, host and port are required", "error");
    return;
  }
  try {
    await api.createProxy(payload);
    toast(`Proxy "${payload.name}" added`, "success");
    e.target.reset();
    state.proxies = await api.listProxies();
    renderProxiesList();
    renderStats();
    // Switch to list tab.
    document.querySelector('#proxy-tabs [data-tab="list"]').click();
  } catch (err) { toast("Add failed: " + (err.message || err), "error"); }
}

async function onProxyBulk(e) {
  e.preventDefault();
  const text = $("px-bulk-text").value;
  const type = $("px-bulk-type").value;
  const resEl = $("px-bulk-result");
  if (!text.trim()) { toast("Paste a proxy list first", "error"); return; }
  try {
    const r = await api.bulkImportProxies(text, type);
    resEl.hidden = false;
    resEl.innerHTML =
      `<div>Added: <b>${r.added.length}</b> &nbsp; Skipped: ${r.skipped}` +
      (r.error_count ? ` &nbsp; Errors: ${r.error_count}` : "") + `</div>` +
      (r.added.length ? `<div class="dim">${r.added.map(esc).join(", ")}</div>` : "");
    toast(`Imported ${r.added.length} proxies`, "success");
    $("px-bulk-text").value = "";
    state.proxies = await api.listProxies();
    renderProxiesList();
    renderStats();
  } catch (err) {
    toast("Import failed: " + (err.message || err), "error");
  }
}

async function onFetchFree() {
  const btn = $("btn-fetch-free");
  btn.disabled = true;
  btn.textContent = "Fetching… (may take 30s)";
  try {
    const r = await api.fetchFree(20);
    toast(`Added ${r.count} free proxies (testing only)`,
      r.count ? "success" : "info");
    state.proxies = await api.listProxies();
    renderProxiesList();
    renderStats();
  } catch (err) {
    toast("Fetch failed: " + (err.message || err), "error");
  }
  btn.disabled = false;
  btn.innerHTML = "🎲 Fetch free proxies (testing)";
}

/* ---------------- Sync modal ---------------- */
/* Picker data comes from /api/profile-picker (ALL profiles), never
 * the current table page/filter (E9). Cached per modal open. */
let _pickerProfiles = null;
async function loadPickerProfiles() {
  try {
    const data = await api.profilePicker();
    _pickerProfiles = data.profiles || [];
    if (data.truncated) {
      toast(`Picker shows first ${_pickerProfiles.length} of ${data.total} profiles.`, "info");
    }
  } catch (e) {
    _pickerProfiles = state.profiles;
    toast("Could not load full profile list: " + (e.message || e), "error");
  }
  return _pickerProfiles;
}
function pickerBusy(p) {
  return ["running", "starting", "downloading", "stopping",
          "exit_unconfirmed"].includes(p.status);
}
function syncProfileOptions(exclude) {
  return (_pickerProfiles || state.profiles)
    .filter(p => p.name !== exclude)
    .map(p => {
      const busy = pickerBusy(p);
      return `<option value="${esc(p.name)}"${busy ? " disabled" : ""}>${esc(p.name)} [${esc(p.engine || "camoufox")}]${busy ? " (running)" : ""}</option>`;
    }).join("");
}

// M7: adopt a live session this page did not start (e.g. after a
// reload) via the no-id status call, which returns {sessions:[...]}.
async function adoptSyncSession() {
  if (state.syncSessionId) return window.__lastSyncStatus || null;
  try {
    const data = await api.syncStatus();
    const sessions = (data && data.sessions) || [];
    const live = sessions.find(x => x && x.session_id
      && (x.alive || (x.state && x.state !== "stopped")));
    if (!live) return null;
    state.syncSessionId = live.session_id;
    window.__lastSyncStatus = live;
    window.__syncSessionCount = sessions.length;
    return live;
  } catch { return null; }
}
async function openSync() {
  openModal("modal-sync");
  const masterSel = $("sync-master");
  const prevMaster = masterSel.value;
  masterSel.innerHTML = `<option value="">Loading profiles…</option>`;
  await loadPickerProfiles();
  await adoptSyncSession();
  masterSel.innerHTML = syncProfileOptions(null) || `<option value="">No profiles yet</option>`;
  // Reflect the live session (or previous choice), never reset blind.
  // The live master is running, so its option is disabled — it must
  // still be the selected one (disabled-but-selected), or the select
  // displays some other profile while a session is live.
  const st = window.__lastSyncStatus;
  const want = (state.syncSessionId && st && st.master) || prevMaster;
  if (want && [...masterSel.options].some(o => o.value === want
      && (state.syncSessionId || !o.disabled)))
    masterSel.value = want;
  renderSyncFollowers();
  if (state.syncSessionId && st && st.followers) {
    const fset = new Set(Object.keys(st.followers));
    $("sync-followers").querySelectorAll("input[type=checkbox]").forEach(cb => {
      if (fset.has(cb.value)) cb.checked = true;
    });
  }
  masterSel.onchange = renderSyncFollowers;
  if (state.syncSessionId && window.__lastSyncStatus)
    renderSyncStatus(window.__lastSyncStatus);
  refreshSyncStatus();
  startSyncPolling();
}

function renderSyncFollowers() {
  const checkedBefore = new Set(
    [...$("sync-followers").querySelectorAll("input[type=checkbox]:checked")]
      .map(c => c.value));
  const master = $("sync-master").value;
  const all = _pickerProfiles || state.profiles;
  const masterEngine = (all.find(p => p.name === master) || {}).engine;
  const box = $("sync-followers");
  const rows = all.filter(p => p.name !== master);
  if (rows.length === 0) {
    box.innerHTML = `<div class="ps-empty">No other profiles to mirror to.</div>`;
    return;
  }
  box.innerHTML = rows.map(p => {
    const busy = pickerBusy(p);
    const wrongEngine = masterEngine && p.engine !== masterEngine;
    const off = busy || wrongEngine;
    const note = busy ? " (running)"
      : wrongEngine ? ` (${esc(p.engine)} — sync is same-engine only)` : "";
    const liveFollower = !!(state.syncSessionId
      && window.__lastSyncStatus && window.__lastSyncStatus.followers
      && window.__lastSyncStatus.followers[p.name]);
    return `<label class="ps-check${off ? " off" : ""}">
      <input type="checkbox" value="${esc(p.name)}"${off ? " disabled" : ""}${(checkedBefore.has(p.name) || liveFollower) ? " checked" : ""}>
      <span class="ps-check-name">${esc(p.name)} [${esc(p.engine || "camoufox")}]${note}</span>
    </label>`;
  }).join("");
}

let _syncPollTimer = null;
function startSyncPolling() {
  stopSyncPolling();
  _syncPollTimer = setInterval(() => {
    if ($("modal-sync").hidden) { stopSyncPolling(); return; }
    refreshSyncStatus(true);  // also adopts a session started elsewhere
  }, 2500);
}
function stopSyncPolling() {
  if (_syncPollTimer) clearInterval(_syncPollTimer);
  _syncPollTimer = null;
}

function renderSyncStatus(st, staleNote) {
  const box = $("sync-status");
  const stopBtn = $("btn-sync-stop");
  const startBtn = $("btn-sync-start");
  if (!st) {
    window.__lastSyncStatus = null;
    box.hidden = true;
    box.innerHTML = "";
    stopBtn.hidden = true;
    startBtn.disabled = false;
    return;
  }
  window.__lastSyncStatus = st;
  // Selects must show the session's real settings.
  if ($("sync-typing")) $("sync-typing").value = st.typing_enabled ? "1" : "0";
  if ($("sync-headless")) $("sync-headless").value = st.headless ? "1" : "0";
  const frows = Object.entries(st.followers || {}).map(([n, f]) =>
    `${esc(n)}: ${esc(f.state)} (mirrored ${f.mirrored}, dropped ${f.dropped}, queued ${f.queue_depth})`
  ).join("<br>");
  box.hidden = false;
  box.innerHTML =
    `<span class="ok">Session ${esc(st.session_id)}</span> &middot; ` +
    `master <b>${esc(st.master)}</b> &middot; ` +
    `mirrored <b>${st.mirrored_total}</b> &middot; ` +
    `typing ${st.typing_enabled ? "on" : "off"} &middot; ` +
    `${st.alive ? "alive" : "stopped"} &middot; ` +
    `${st.headless ? "headless (invisible)" : "visible"} &middot; ` +
    `master ${st.master_ready ? "ready" : "launching/failed"}<br>${frows}` +
    (st.last_error ? `<br><span class="err">${esc(st.last_error)}</span>` : "") +
    (staleNote ? `<br><span class="err">${esc(staleNote)}</span>` : "");
  stopBtn.hidden = false;
  startBtn.disabled = true;
}

async function refreshSyncStatus(quiet) {
  if (!state.syncSessionId) {
    const adopted = await adoptSyncSession();
    if (!adopted) { renderSyncStatus(null); return; }
    renderSyncStatus(adopted, window.__syncSessionCount > 1
      ? window.__syncSessionCount + " sync sessions are running; showing the first."
      : null);
    return;
  }
  try {
    renderSyncStatus(await api.syncStatus(state.syncSessionId));
  } catch (e) {
    if (quiet && window.__lastSyncStatus) {
      // A failed poll does not prove the session died: keep showing
      // the last known state and keep Start disabled.
      renderSyncStatus(window.__lastSyncStatus,
        "Status check failed (" + (e.message || e) + ") — showing last known state; session may still be alive.");
      return;
    }
    if (!quiet && e && e.status === 404) state.syncSessionId = null;
    if (window.__lastSyncStatus && state.syncSessionId) {
      renderSyncStatus(window.__lastSyncStatus,
        "Status check failed — session state unknown.");
      return;
    }
    renderSyncStatus(null);
  }
}

if ($("form-sync")) $("form-sync").addEventListener("submit", async (e) => {
  e.preventDefault();
  const master = $("sync-master").value;
  const followers = [...$("sync-followers").querySelectorAll("input[type=checkbox]:checked")]
    .map(c => c.value);
  if (!master) { toast("Pick a master profile.", "error"); return; }
  if (followers.length === 0) { toast("Pick at least one follower.", "error"); return; }
  if (followers.includes(master)) { toast("Master cannot also be a follower.", "error"); return; }
  const payload = {
    master,
    followers,
    headless: $("sync-headless").value === "1",
    typing: $("sync-typing").value === "1",
  };
  try {
    const res = await api.syncStart(payload);
    state.syncSessionId = res.session_id;
    renderSyncStatus(res.status);
    startSyncPolling();
    // Start returns before browsers launch: say "starting", and let
    // the 2.5s status poll show ready/failed truthfully (E9).
    toast(res.status && res.status.master_ready
      ? `Sync session running: ${master} → ${followers.length} follower(s).`
      : `Sync session starting: ${master} → ${followers.length} follower(s) — watch status below.`,
      "success");
  } catch (err) {
    toast("Sync start failed: " + (err.message || err), "error");
  }
});

if ($("btn-sync-stop")) $("btn-sync-stop").addEventListener("click", async () => {
  if (!state.syncSessionId) return;
  try {
    const res = await api.syncStop(state.syncSessionId);
    if (res.exit_unconfirmed) {
      // Honest stop (E9): keep the session id so Stop can retry;
      // profile locks stay held server-side until exit is proven.
      toast("Stop not confirmed — browsers may still be closing. Retry Stop.", "error");
      renderSyncStatus(res.status);
      return;
    }
    toast("Sync session stopped.", "success");
  } catch (err) {
    toast("Sync stop failed: " + (err.message || err), "error");
    return;
  }
  state.syncSessionId = null;
  renderSyncStatus(null);
  refreshProfiles();
});

if ($("btn-sync-nav")) $("btn-sync-nav").addEventListener("click", async () => {
  const url = $("sync-nav-url").value.trim();
  if (!state.syncSessionId) { toast("Start a sync session first.", "error"); return; }
  if (!/^https?:\/\//.test(url)) { toast("Enter an http(s) URL.", "error"); return; }
  try {
    renderSyncStatus(await api.syncNavigate(state.syncSessionId, url));
    toast("All windows navigating to " + url, "success");
  } catch (err) {
    toast("Navigate failed: " + (err.message || err), "error");
  }
});

if ($("sync-typing")) $("sync-typing").addEventListener("change", async (e) => {
  if (!state.syncSessionId) return; // applies at start otherwise
  try {
    renderSyncStatus(await api.syncTyping(state.syncSessionId, e.target.value === "1"));
    toast("Typing mirror " + (e.target.value === "1" ? "enabled." : "disabled."), "success");
  } catch (err) {
    toast("Typing toggle failed: " + (err.message || err), "error");
  }
});

/* ---------------- RPA (Phase 7) ---------------- */
const rpa = { recipes: [], pollTimer: null };

async function rpaProfileOptions() {
  // All profiles via the picker endpoint, not the table page (E11).
  const sel = $("rpa-profile");
  const keep = sel.value;
  const rows = await loadPickerProfiles();
  sel.innerHTML = (rows || [])
    .map(p => `<option value="${esc(p.name)}"${pickerBusy(p) ? " disabled" : ""}>${esc(p.name)} [${esc(p.engine || "camoufox")}]${pickerBusy(p) ? " (running)" : ""}</option>`).join("")
    || `<option value="">— no profiles —</option>`;
  if (keep && [...sel.options].some(o => o.value === keep && !o.disabled))
    sel.value = keep;
}

function renderRpaRecipes(recipes) {
  rpa.recipes = recipes || [];
  const box = $("rpa-recipes-list");
  if (!rpa.recipes.length) {
    box.innerHTML = `<div class="ps-empty">No recipes yet — paste a recipe JSON below and save it.</div>`;
    return;
  }
  box.innerHTML = rpa.recipes.map(r => `
    <div class="ps-check-row" style="display:flex;gap:8px;align-items:center;margin:4px 0">
      <span style="flex:1"><strong>${esc(r.name)}</strong>
        <span class="ps-flabel-hint">${esc(r.id)} · ${r.step_count} step(s) · ${esc(r.base_url || "")}${r.promote_repairs ? " · 🩹 auto-promote repairs ON" : r.has_fallbacks ? " · self-healing fallbacks" : ""}</span></span>
      <button class="ps-btn ghost" data-rpa-versions="${esc(r.id)}" title="Snapshot versions / rollback">Versions</button>
      <button class="ps-btn ghost" data-rpa-run="${esc(r.id)}">Run…</button>
      <button class="ps-btn ghost" data-rpa-del="${esc(r.id)}" title="Delete">✕</button>
    </div>`).join("");
  box.querySelectorAll("[data-rpa-run]").forEach(b =>
    b.addEventListener("click", async () => {
      // One run path (E11): list Run only selects the recipe and
      // opens the Run form — profile/data/headless live there, so
      // the two paths can never disagree about what runs.
      document.querySelector('#rpa-tabs [data-tab="run"]').click();
      rpaProfileOptions();
      await populateRpaRun(b.getAttribute("data-rpa-run"));
    }));
  box.querySelectorAll("[data-rpa-versions]").forEach(b =>
    b.addEventListener("click", async () => {
      const id = b.getAttribute("data-rpa-versions");
      try {
        const v = await api.rpaVersions(id);
        if (!v.versions.length) {
          toast("No snapshot versions yet (created when a repair is promoted).", "info");
          return;
        }
        const latest = v.versions[v.versions.length - 1];
        if (await psConfirm({
          title: `Roll back recipe to version ${latest}?`,
          body: `Snapshots: ${v.versions.join(", ")}. The live recipe is replaced by version ${latest}.`,
          confirmLabel: "Roll back", danger: true,
        })) {
          await api.rpaRollback(id, latest);
          toast("Recipe rolled back to version " + latest + ".", "success");
          await renderRpaRecipes(await api.rpaRecipes());
        }
      } catch (err) { toast("Versions failed: " + (err.message || err), "error"); }
    }));
  box.querySelectorAll("[data-rpa-del]").forEach(b =>
    b.addEventListener("click", async () => {
      const id = b.getAttribute("data-rpa-del");
      if (!(await psConfirm({
        title: `Delete recipe ${id}?`,
        body: "This cannot be undone.",
        confirmLabel: "Delete", danger: true,
      }))) return;
      try { await api.rpaDeleteRecipe(id); toast("Recipe deleted.", "success"); }
      catch (err) { toast("Delete failed: " + (err.message || err), "error"); }
      await renderRpaRecipes(await api.rpaRecipes());
    }));
}

function renderRpaJobs(jobs) {
  const box = $("rpa-jobs-list");
  const stale = box.querySelector(".rpa-stale-note");
  if (stale) stale.remove();
  if (!jobs || !jobs.length) {
    box.innerHTML = `<div class="ps-empty">No jobs yet.</div>`;
    window.__rpaJobsSig = "[]";
    return;
  }
  // Identical poll result: leave the DOM (and any typed answer /
  // open log / focus) completely alone.
  const sig = JSON.stringify(jobs);
  if (sig === window.__rpaJobsSig && box.children.length) return;
  window.__rpaJobsSig = sig;
  const savedAnswers = {};
  box.querySelectorAll('input[id^="rpa-ans-"]').forEach(inp => {
    savedAnswers[inp.id] = inp.value;
  });
  const savedLogs = {};
  box.querySelectorAll('pre[id^="rpa-log-"]').forEach(pre => {
    if (!pre.hidden) savedLogs[pre.id] = pre.textContent;
  });
  const focusedId = document.activeElement
    && box.contains(document.activeElement) ? document.activeElement.id : null;
  box.innerHTML = jobs.map(j => {
    const pa = j.pending_action;
    const ask = pa ? `
      <div style="margin-top:6px;padding:6px;border:1px dashed var(--ps-accent,#7c5cff);border-radius:6px">
        <div><strong>Operator needed:</strong> ${esc(pa.question || pa.type || "input")}</div>
        <div style="display:flex;gap:6px;margin-top:4px">
          <input class="ps-in" style="flex:1" id="rpa-ans-${esc(j.job_id)}" placeholder="Type the answer…">
          <button class="ps-btn primary" data-rpa-ans="${esc(j.job_id)}">Answer</button>
        </div>
      </div>` : "";
    const stop = (j.status === "running" || j.status === "starting" || j.status === "downloading")
      ? ` <button class="ps-btn ghost" data-rpa-stop="${esc(j.job_id)}">Stop</button>`
      : j.status === "stopping"
        ? ` <button class="ps-btn ghost" disabled>Stopping…</button>` : "";
    const resume = ["interrupted", "error", "stopped"].includes(j.status)
      ? ` <button class="ps-btn ghost" data-rpa-resume="${esc(j.job_id)}">Resume${j.resume_row ? " from row " + j.resume_row : ""}</button>` : "";
    return `
    <div class="ps-check-row" style="margin:6px 0;padding:6px;border-bottom:1px solid rgba(255,255,255,.06)">
      <div style="display:flex;gap:8px;align-items:center">
        <span style="flex:1"><strong>${esc(j.recipe_name || j.recipe_id)}</strong>
          <span class="ps-flabel-hint">${esc(j.job_id)} · ${esc(j.profile_name)} ·
          ${esc(j.status)} · ${esc(relTime(j.started_at))}</span></span>
        <button class="ps-btn ghost" data-rpa-detail="${esc(j.job_id)}">Logs</button>${stop}${resume}
      </div>
      ${ask}
      <pre id="rpa-log-${esc(j.job_id)}" hidden
        style="max-height:160px;overflow:auto;font-size:11px;white-space:pre-wrap"></pre>
    </div>`;
  }).join("");
  for (const [id, v] of Object.entries(savedAnswers)) {
    const inp = $(id);
    if (inp) inp.value = v;
  }
  for (const [id, v] of Object.entries(savedLogs)) {
    const pre = $(id);
    if (pre) { pre.textContent = v; pre.hidden = false; }
  }
  if (focusedId && $(focusedId)) $(focusedId).focus();
  box.querySelectorAll('input[id^="rpa-ans-"]').forEach(inp =>
    inp.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        box.querySelector(`[data-rpa-ans="${inp.id.slice(8)}"]`)?.click();
      }
    }));
  box.querySelectorAll("[data-rpa-ans]").forEach(b =>
    b.addEventListener("click", async () => {
      const id = b.getAttribute("data-rpa-ans");
      const inp = $("rpa-ans-" + id);
      try {
        await api.rpaJobAnswer(id, inp.value);
        toast("Answer sent.", "success");
      } catch (err) { toast("Answer failed: " + (err.message || err), "error"); }
      await renderRpaJobs(await api.rpaJobs());
    }));
  box.querySelectorAll("[data-rpa-stop]").forEach(b =>
    b.addEventListener("click", async () => {
      try {
        const r = await api.rpaJobStop(b.getAttribute("data-rpa-stop"));
        toast(r.live ? "Stop requested." : (r.note || "No live worker to stop."),
              r.live ? "success" : "info");
      }
      catch (err) { toast("Stop failed: " + (err.message || err), "error"); }
      await renderRpaJobs(await api.rpaJobs());
    }));
  box.querySelectorAll("[data-rpa-resume]").forEach(b =>
    b.addEventListener("click", async () => {
      try {
        await api.rpaResume(b.getAttribute("data-rpa-resume"));
        toast("Job resumed.", "success");
      } catch (err) { toast("Resume failed: " + (err.message || err), "error"); }
      await renderRpaJobs(await api.rpaJobs());
    }));
  box.querySelectorAll("[data-rpa-detail]").forEach(b =>
    b.addEventListener("click", async () => {
      const id = b.getAttribute("data-rpa-detail");
      const pre = $("rpa-log-" + id);
      if (!pre.hidden) { pre.hidden = true; return; }
      try {
        const st = await api.rpaJobStatus(id);
        pre.textContent = (st.log_tail || []).join("\n") || "(no logs)";
        const sum = st.summary || {};
        if (sum.success !== undefined)
          pre.textContent += `\n— success: ${sum.success}, failed: ${sum.failed}`;
        pre.hidden = false;
      } catch (err) { toast("Could not load logs: " + (err.message || err), "error"); }
    }));
}

function renderRpaJobsError(err) {
  // L5: a failed poll must not leave a stale list looking live.
  window.__rpaJobsSig = null;
  const box = $("rpa-jobs-list");
  if (!box) return;
  const note = `<div class="ps-empty rpa-stale-note">Jobs refresh failed: ${esc(err.message || err)} — list below may be stale.</div>`;
  if (box.children.length && !box.querySelector(".rpa-stale-note"))
    box.insertAdjacentHTML("afterbegin", note);
  else if (!box.children.length) box.innerHTML = note;
}
async function rpaRefreshAll() {
  try { renderRpaRecipes(await api.rpaRecipes()); }
  catch (err) { $("rpa-recipes-list").innerHTML = `<div class="ps-empty">Load failed: ${esc(err.message || err)}</div>`; }
  try { renderRpaJobs(await api.rpaJobs()); }
  catch (err) { renderRpaJobsError(err); }
}

function rpaStartPoll() {
  rpaStopPoll();
  rpa.pollTimer = setInterval(async () => {
    if ($("modal-rpa").hidden) { rpaStopPoll(); return; }
    try { renderRpaJobs(await api.rpaJobs()); }
    catch (err) { renderRpaJobsError(err); /* keep polling */ }
  }, 3000);
}
function rpaStopPoll() {
  if (rpa.pollTimer) { clearInterval(rpa.pollTimer); rpa.pollTimer = null; }
}

if ($("nav-rpa")) $("nav-rpa").addEventListener("click", async () => {
  // Attach workflow builder first (so its buttons always work).
  try { initWorkflowBuilder(); } catch (e) { console.warn("wf init:", e); }
  try { renderRpaActivities(); } catch (e) { console.warn("rpa activities:", e); }
  openModal("modal-rpa");
  rpaProfileOptions();
  populateRpaRun();
  await rpaRefreshAll();
  rpaStartPoll();
});
/* ---------------- RPA page inspector (live page -> field list) -------- */
if ($("btn-rpa-inspect")) $("btn-rpa-inspect").addEventListener("click", async () => {
  const btn = $("btn-rpa-inspect");
  const box = $("rpa-inspect-result");
  const profile = $("rpa-profile").value;
  const url = $("rpa-inspect-url").value.trim();
  if (!profile) { toast("Pick a profile first.", "error"); return; }
  if (!url) { markInvalid($("rpa-inspect-url"), "Enter a page URL to inspect."); return; }
  btn.disabled = true;
  btn.textContent = "Inspecting…";
  box.innerHTML = `<div class="ps-empty">Opening the page on "${esc(profile)}"&hellip;</div>`;
  try {
    const r = await api.rpaInspect({
      profile_name: profile, url,
      headless: $("rpa-headless").value === "1",
    });
    const selOf = (el) => el.id ? "#" + el.id
      : el.name ? `[name="${el.name}"]`
      : el.placeholder ? `[placeholder="${el.placeholder}"]` : "(no selector)";
    const row = (tag, main, sub) => `
      <div class="ps-group-row">
        <span class="ps-tag">${esc(tag)}</span>
        <span class="ps-mono">${esc(main)}</span>
        ${sub ? `<span class="dim">${esc(sub)}</span>` : ""}
      </div>`;
    const parts = [];
    parts.push(row("URL", r.final_url || url,
      `${(r.inputs || []).length} inputs · ${(r.selects || []).length} selects · ` +
      `${(r.textareas || []).length} textareas · ${(r.buttons || []).length} buttons`));
    (r.inputs || []).forEach(el =>
      parts.push(row("input", selOf(el), el.type || "text")));
    (r.selects || []).forEach(el =>
      parts.push(row("select", selOf(el),
        (el.options || []).map(o => o.text || o.value).join(", "))));
    (r.textareas || []).forEach(el =>
      parts.push(row("textarea", selOf(el), el.placeholder || "")));
    (r.buttons || []).forEach(el =>
      parts.push(row("button", el.text || "(no text)", el.type || "")));
    box.innerHTML = parts.join("");
    toast("Inspection done.", "success");
  } catch (err) {
    box.innerHTML = `<div class="ps-empty">Inspect failed: ${esc(err.message || err)}</div>`;
    toast("Inspect failed: " + (err.message || err), "error");
  }
  btn.disabled = false;
  btn.textContent = "Inspect page";
});

if ($("btn-rpa-refresh")) $("btn-rpa-refresh").addEventListener("click", rpaRefreshAll);
if ($("btn-rpa-create")) $("btn-rpa-create").addEventListener("click", async () => {
  const raw = $("rpa-recipe-json").value.trim();
  if (!raw) { toast("Paste a recipe JSON first.", "error"); return; }
  let body;
  try { body = JSON.parse(raw); }
  catch { toast("Invalid JSON.", "error"); return; }
  try {
    const res = await api.rpaCreateRecipe(body);
    toast("Recipe saved: " + res.id, "success");
    $("rpa-recipe-json").value = "";
    renderRpaRecipes(await api.rpaRecipes());
  } catch (err) { toast("Save failed: " + (err.message || err), "error"); }
});


/* ---------------- Lane H: bulk proxy tools / backups / TOTP -------- */
let ptPreviewId = null;
async function ndjsonPost(path, body, onEvent) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 600000);
  let res;
  try {
    res = await fetch(path, { method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}), signal: ctrl.signal });
  } catch (e) {
    clearTimeout(timer);
    throw new ApiError(0, e && e.name === "AbortError"
      ? "Request timed out" : "Backend unreachable — is it running on this host?");
  }
  if (!res.ok) {
    clearTimeout(timer);
    let msg = "HTTP " + res.status;
    try {
      const data = await res.json();
      if (data && data.error) msg = data.error;
    } catch { /* keep HTTP status */ }
    if (res.status === 401 && !window.location.pathname.startsWith("/login"))
      window.location.href = "/login";
    throw new ApiError(res.status, msg);
  }
  let last = null;
  const handleLine = (line) => {
    if (!line.trim()) return;
    try { last = JSON.parse(line); if (onEvent) onEvent(last); } catch {}
  };
  try {
    if (res.body && res.body.getReader) {
      // True streaming: progress events render as they arrive.
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop();
        lines.forEach(handleLine);
      }
      handleLine(buf);
    } else {
      (await res.text()).split("\n").forEach(handleLine);
    }
  } finally {
    clearTimeout(timer);
  }
  return last;
}
function ptShow(html) {
  const box = $("pt-result"); box.hidden = false; box.innerHTML = html;
}
async function renderSpares() {
  const box = $("pt-spares");
  try {
    const data = await req("GET", "/api/proxy-tools/spares");
    const rows = (data.spares || []).map(s =>
      `<div class="ps-group-row"><span class="ps-mono">${esc(s.host)}:${esc(s.port)}</span>` +
      `<span class="ps-tag">${esc(s.verdict || "unchecked")}</span>` +
      (s.latency_ms != null ? `<span class="dim">${esc(s.latency_ms)}ms</span>` : "") +
      `</div>`).join("");
    box.innerHTML = rows || '<div class="ps-empty">Spare pool empty — paste proxies and "Save list as spares".</div>';
  } catch (e) { box.innerHTML = `<div class="ps-empty">${esc(e.message || e)}</div>`; }
}
if ($("nav-proxy-tools")) $("nav-proxy-tools").addEventListener("click", () => {
  const sel = (typeof selectedNames === "function") ? selectedNames() : [];
  if (sel.length) $("pt-names").value = sel.join("\n");
  ptPreviewId = null; $("pt-apply").disabled = true;
  renderSpares(); openModal("modal-proxy-tools");
});
if ($("pt-add-spares")) $("pt-add-spares").addEventListener("click", async () => {
  try {
    const out = await req("POST", "/api/proxy-tools/spares",
      JSON.stringify({proxy_text: $("pt-proxies").value}));
    toast((out.added || []).length + " spare(s) saved", "ok");
    renderSpares();
  } catch (e) { toast(e.message || e, "error"); }
});
if ($("pt-check-spares")) $("pt-check-spares").addEventListener("click", async () => {
  ptShow('<div class="ps-empty">Checking spares (3 attempts each)…</div>');
  try {
    const done = await ndjsonPost("/api/proxy-tools/check", {spares: true},
      ev => { if (ev.event === "checked")
        ptShow(`<div class="ps-empty">Checked ${ev.index + 1}/${ev.total}…</div>`); });
    const rows = ((done && done.results) || []).map(r =>
      `<div class="ps-group-row"><span class="ps-mono">${esc(r.proxy.host)}:${esc(r.proxy.port)}</span>` +
      `<span class="ps-tag">${esc(r.verdict)}${r.reason ? " · " + esc(r.reason) : ""}</span></div>`).join("");
    ptShow(rows || '<div class="ps-empty">No spares to check.</div>');
    renderSpares();
  } catch (e) { toast(e.message || e, "error"); }
});
if ($("pt-preview")) $("pt-preview").addEventListener("click", async () => {
  const names = $("pt-names").value.split("\n").map(s => s.trim()).filter(Boolean);
  try {
    const out = await req("POST", "/api/proxy-tools/preview", JSON.stringify({
      mode: $("pt-mode").value, assignment: $("pt-assignment").value,
      names, proxy_text: $("pt-proxies").value}));
    ptPreviewId = out.preview_id;
    $("pt-apply").disabled = !(out.summary && out.summary.assign);
    ptShow((out.rows || []).map(r =>
      `<div class="ps-group-row"><span>${esc(r.profile)}</span>` +
      `<span class="dim">${esc(r.current ? r.current.host + ":" + r.current.port : "direct")}</span>` +
      `<span>→</span><span class="ps-mono">${esc(r.target ? r.target.host + ":" + r.target.port : "—")}</span>` +
      `<span class="ps-tag">${esc(r.action)}${r.reason ? " · " + esc(r.reason) : ""}</span></div>`).join("")
      || '<div class="ps-empty">Nothing to do.</div>');
  } catch (e) { toast(e.message || e, "error"); }
});
if ($("pt-apply")) $("pt-apply").addEventListener("click", async () => {
  if (!ptPreviewId) return;
  try {
    const done = await ndjsonPost("/api/proxy-tools/apply",
      {preview_id: ptPreviewId},
      ev => { if (ev.event === "applied" || ev.event === "skipped")
        ptShow(`<div class="ps-empty">${esc(ev.profile)}: ${ev.ok ? "applied" : "skipped — " + esc(ev.reason || "")} (${ev.index + 1}/${ev.total})</div>`); });
    ptPreviewId = null; $("pt-apply").disabled = true;
    toast(((done && done.applied) || 0) + " applied, " +
          ((done && done.skipped) || 0) + " skipped", "ok");
    renderSpares(); refreshProfiles();
  } catch (e) { toast(e.message || e, "error"); }
});
["pt-mode", "pt-assignment", "pt-names", "pt-proxies"].forEach(id => {
  const el = $(id);
  if (!el) return;
  const invalidate = () => {
    if (!ptPreviewId) return;
    ptPreviewId = null;
    if ($("pt-apply")) $("pt-apply").disabled = true;
    ptShow('<div class="ps-empty">Inputs changed since preview — run Preview again before applying.</div>');
  };
  el.addEventListener("input", invalidate);
  el.addEventListener("change", invalidate);
});
async function renderBackups() {
  const box = $("bk-list");
  box.innerHTML = '<div class="ps-empty">Loading…</div>';
  try {
    const data = await req("GET", "/api/backups",
      undefined, { timeout: 60000 });
    box.innerHTML = (data.profiles || []).map(p => {
      const latest = (p.backups || [])[0];
      return `<div class="ps-group-row"><span>${esc(p.profile)}</span>` +
        `<span class="ps-tag">${p.running ? "running" : (p.due ? "due" : "backed up")}</span>` +
        `<span class="dim">${latest ? esc(latest.filename) : "no backup yet"}</span>` +
        (latest ? `<button type="button" class="ps-btn ghost sm" data-restore="${esc(p.profile)}" data-file="${esc(latest.filename)}">Restore as new</button>` : "") +
        `</div>`;
    }).join("") || '<div class="ps-empty">No profiles.</div>';
    box.querySelectorAll("[data-restore]").forEach(btn =>
      btn.addEventListener("click", async () => {
        if (!(await psConfirm({
          title: `Restore backup of "${btn.dataset.restore}" as a new profile?`,
          body: btn.dataset.file || "",
          confirmLabel: "Restore",
        }))) return;
        try {
          // Backups zip/unzip whole profile dirs: no backend
          // budget, so a long frontend one (10 min) instead of
          // the 20s default aborting mid-restore.
          const out = await req("POST", "/api/backups/restore",
            JSON.stringify({ profile: btn.dataset.restore,
              filename: btn.dataset.file }),
            { timeout: 600000 });
          toast("Restored as " + out.profile, "ok");
          renderBackups(); refreshProfiles();
        } catch (e) { toast(e.message || e, "error"); }
      }));
  } catch (e) { box.innerHTML = `<div class="ps-empty">${esc(e.message || e)}</div>`; }
}
if ($("nav-backups")) $("nav-backups").addEventListener("click", () => {
  renderBackups(); openModal("modal-backups");
});
if ($("bk-run-due")) $("bk-run-due").addEventListener("click", async () => {
  try {
    const out = await req("POST", "/api/backups/run-due", "{}",
      { timeout: 600000 });
    toast(out.created + " backup(s) created, " + out.skipped + " skipped", "ok");
    renderBackups();
  } catch (e) { toast(e.message || e, "error"); }
});
if ($("bk-checkpoint")) $("bk-checkpoint").addEventListener("click", async () => {
  try {
    await req("POST", "/api/backups/checkpoint", "{}",
      { timeout: 600000 });
    toast("Checkpoints done", "ok"); renderBackups();
  } catch (e) { toast(e.message || e, "error"); }
});
if ($("bk-save-password")) $("bk-save-password").addEventListener("click", async () => {
  if (!$("bk-password").value) {
    const plain = await psConfirm({
      title: "Switch to plain (unencrypted) backups?",
      body: "The backup password is empty. Future backups will not be encrypted.",
      confirmLabel: "Use plain backups", danger: true,
    });
    if (!plain) return;
  }
  try {
    const out = await req("POST", "/api/backups/password",
      JSON.stringify({password: $("bk-password").value}));
    $("bk-password").value = "";
    toast(out.encrypted_backups ? "Encrypted backups ON" : "Plain backups", "ok");
  } catch (e) { toast(e.message || e, "error"); }
});
function totpShow(msg) {
  const box = $("totp-result"); box.hidden = false;
  box.innerHTML = `<div class="ps-empty">${esc(msg)}</div>`;
}
if ($("totp-save")) $("totp-save").addEventListener("click", async () => {
  const name = $("totp-profile").value.trim();
  if (!name) { toast("Enter a profile name", "error"); return; }
  try {
    await req("PUT", "/api/profiles/" + encodeURIComponent(name) + "/totp",
      JSON.stringify({secret: $("totp-secret").value}));
    $("totp-secret").value = "";
    totpShow("2FA secret saved for " + name + " (encrypted).");
  } catch (e) { toast(e.message || e, "error"); }
});
if ($("totp-copy")) $("totp-copy").addEventListener("click", async () => {
  const name = $("totp-profile").value.trim();
  if (!name) { toast("Enter a profile name", "error"); return; }
  try {
    const out = await req("POST",
      "/api/profiles/" + encodeURIComponent(name) + "/totp/code", "{}");
    copyText(out.code, "2FA code copied (" + out.seconds_remaining + "s left)");
    totpShow("Code copied — valid " + out.seconds_remaining + "s.");
  } catch (e) { toast(e.message || e, "error"); }
});
if ($("totp-delete")) $("totp-delete").addEventListener("click", async () => {
  const name = $("totp-profile").value.trim();
  if (!name) { toast("Enter a profile name", "error"); return; }
  if (!(await psConfirm({
    title: `Delete the 2FA secret for "${name}"?`,
    body: "You will need the original secret to add it back.",
    confirmLabel: "Delete", danger: true,
  }))) return;
  try {
    await req("DELETE", "/api/profiles/" + encodeURIComponent(name) + "/totp");
    totpShow("2FA secret removed for " + name + ".");
  } catch (e) { toast(e.message || e, "error"); }
});
if ($("comp-dry-run")) $("comp-dry-run").addEventListener("click", async () => {
  const input = $("comp-file");
  if (!input.files || !input.files[0]) { toast("Choose a file first", "error"); return; }
  const form = new FormData(); form.append("file", input.files[0]);
  const box = $("comp-result"); box.hidden = false;
  box.innerHTML = '<div class="ps-empty">Parsing…</div>';
  try {
    const out = await req("POST", "/api/migrate/competitor/dry-run", form, {raw: true});
    const s = out.summary || {};
    box.innerHTML =
      `<div class="ps-empty">${s.create} create · ${s.skip} skip · ${s.with_proxy} with proxy · ` +
      `ignored: ${esc((out.ignored_columns || []).join(", ") || "none")} · ` +
      `dropped credentials: ${esc((out.dropped_columns || []).join(", ") || "none")}</div>` +
      (out.rows || []).slice(0, 50).map(r =>
        `<div class="ps-group-row"><span>${esc(r.name || "(unnamed)")}</span>` +
        `<span class="ps-tag">${esc(r.action)}</span>` +
        `<span class="dim">${esc((r.problems || []).join("; "))}</span></div>`).join("");
  } catch (e) {
    box.innerHTML = `<div class="ps-empty">Parsing failed: ${esc(e.message || e)}</div>`;
    toast(e.message || e, "error");
  }
});

/* ---------------- Boot ---------------- */
function wireBootForms() {
  if (wireBootForms._done) return;
  wireBootForms._done = true;
  const gf = $("form-group-new");
  if (gf) gf.addEventListener("submit", onGroupCreate);
  const pf = $("form-proxy-new");
  if (pf) pf.addEventListener("submit", onProxyCreate);
  const pbf = $("form-proxy-bulk");
  if (pbf) pbf.addEventListener("submit", onProxyBulk);
  const ffb = $("btn-fetch-free");
  if (ffb) ffb.addEventListener("click", onFetchFree);
  // Bulk selection bar.
  const sa = $("select-all");
  if (sa) sa.addEventListener("change", () => {
    const visible = state.profiles.filter(matches).map(p => p.name);
    if (sa.checked) visible.forEach(n => state.selected.add(n));
    else visible.forEach(n => state.selected.delete(n));
    renderTable();
  });
  const bl = $("bulk-launch"); if (bl) bl.addEventListener("click", bulkLaunch);
  const bs = $("bulk-stop"); if (bs) bs.addEventListener("click", bulkStop);
  const be = $("bulk-edit"); if (be) be.addEventListener("click", openBulkEdit);
  const bg = $("bulk-move-group"); if (bg) bg.addEventListener("click", openBulkGroup);
  const bss = $("bulk-session"); if (bss) bss.addEventListener("click", openBulkSessionStatus);
  const bx = $("bulk-export"); if (bx) bx.addEventListener("click", bulkExport);
  const bd = $("bulk-delete"); if (bd) bd.addEventListener("click", bulkDelete);
  const bc = $("bulk-clear");
  if (bc) bc.addEventListener("click", () => {
    state.selected.clear();
    renderTable();
  });
  const bef = $("form-bulk-edit");
  if (bef) bef.addEventListener("submit", submitBulkEdit);
  const bgf = $("form-bulk-group");
  if (bgf) bgf.addEventListener("submit", submitBulkGroup);
  const eub = $("ext-upload-btn");
  if (eub) eub.addEventListener("click", onExtensionUpload);
  const rf = $("form-rpa-run");
  if (rf) rf.addEventListener("submit", onRpaRun);
}

(async function boot() {
  applyThemeIcon();
  wireBootForms();  // before any await: slow backend must not leave
                    // forms doing native submits / page reloads
  const themeBtn = $("btn-theme"), logoutBtn = $("btn-logout");
  if (themeBtn) themeBtn.addEventListener("click", () =>
    setTheme(currentTheme() === "light" ? "dark" : "light"));
  if (logoutBtn) logoutBtn.addEventListener("click", logout);
  const cpBtn = $("btn-change-password");
  if (cpBtn) cpBtn.addEventListener("click", () => openChangePassword());
  const cpForm = $("form-change-password");
  if (cpForm) cpForm.addEventListener("submit", submitChangePassword);
  // Boot must reach the profile list even if an early call hangs or
  // fails — skeleton-forever is the Dec 12 regression. requireAuth
  // still redirects on 401; other failures fall through to the list,
  // which renders its own error + retry.
  try { await requireAuth(); } catch { /* list shows the error */ }
  try { state.proxies = await api.listProxies(); } catch { /* non-fatal */ }
  try { await refreshGroups(); } catch { /* non-fatal */ }
  renderProfilesSkeleton();
  await refreshProfiles();
})();

/* ---------------- External API page (Worker A) ---------------- */
Object.assign(api, {
  apiKeys: () => req("GET", "/api/v1/keys").then(d => d.keys || []),
  issueApiKey: (name, scopes) => req("POST", "/api/v1/keys", JSON.stringify({ name, scopes })),
  revokeApiKey: (id) => req("DELETE", "/api/v1/keys/" + id),
  listWebhooks: () => req("GET", "/api/v1/webhooks").then(d => d.webhooks || []),
  registerWebhook: (url, events) => req("POST", "/api/v1/webhooks", JSON.stringify({ url, events })),
  deleteWebhook: (id) => req("DELETE", "/api/v1/webhooks/" + id),
  // Webhook delivery: 3 attempts x 10s + backoff (~33s backend).
  testWebhook: (id) => req("POST", "/api/v1/webhooks/" + id + "/test",
    undefined, { timeout: 60000 }),
});

if ($("nav-api")) $("nav-api").addEventListener("click", async () => {
  const me = await requireAuth().catch(() => null);
  if (!me) { toast("Could not verify your session — check the backend and retry.", "error"); return; }
  if (me.role !== "admin") { toast("API management needs the admin role", "error"); return; }
  clearModalSecrets($("modal-api"));  // M5: shown-once key never reappears
  renderApiSnippet();
  renderAiAccess();
  renderAdsPowerCompat();
  await Promise.all([renderApiKeys(), renderWebhooks()]);
  openModal("modal-api");
});

/* AdsPower Local API compatibility toggle (opt-in, default off).
   Admin-session endpoint; the facade itself is unauthenticated
   loopback-only while enabled — see the risk label in the modal. */
async function renderAdsPowerCompat() {
  const box = $("adspower-compat-toggle");
  const state = $("adspower-compat-state");
  if (!box) return;
  try {
    const r = await req("GET", "/api/adspower-compat");
    box.checked = !!r.enabled;
    if (state) state.textContent = r.enabled
      ? "ON — AdsPower tools can connect at " + (r.base_url || "http://127.0.0.1:8765")
      : "OFF — the AdsPower-compatible routes answer 404.";
  } catch (e) {
    if (state) state.textContent = "Could not read the toggle state (admin only).";
  }
}
if ($("adspower-compat-toggle")) $("adspower-compat-toggle").addEventListener("change", async (e) => {
  const enabled = e.target.checked;
  try {
    const r = await req("POST", "/api/adspower-compat", JSON.stringify({enabled}));
    toast(r.enabled
      ? "AdsPower Local API compatibility ON (loopback only)"
      : "AdsPower Local API compatibility OFF", "success");
  } catch (err) {
    e.target.checked = !enabled;
    toast("Toggle failed: " + (err.message || err), "error");
  }
  renderAdsPowerCompat();
});

function renderApiSnippet() {
  $("api-snippet").textContent =
`import requests
BASE = "${window.location.origin}/api/v1"
H = {"Authorization": "Bearer <PASTE_KEY_HERE>"}
# list profiles
print(requests.get(f"{BASE}/profiles", headers=H).json())
# launch one, then poll status
requests.post(f"{BASE}/profiles/my-profile/launch", headers=H)
print(requests.get(f"{BASE}/profiles/my-profile/status", headers=H).json())`;
}
if ($("btn-copy-snippet")) $("btn-copy-snippet").addEventListener("click", () =>
  copyText($("api-snippet").textContent, "Snippet copied"));

/* AI Access panel: addresses + copy-ready snippets, built from the
   address the dashboard was opened with (127.0.0.1 locally, or the
   Tailscale Serve address remotely) so they are always correct. */
function renderAiAccess() {
  const origin = window.location.origin;
  const mcpUrl = origin + "/mcp";
  if ($("ai-mcp-url")) $("ai-mcp-url").textContent = mcpUrl;
  if ($("ai-api-url")) $("ai-api-url").textContent = origin + "/api/v1";
  if ($("ai-snippet-claude")) $("ai-snippet-claude").textContent =
    `claude mcp add --transport http antidetect ${mcpUrl} --header "Authorization: Bearer <KEY>"`;
  if ($("ai-snippet-json")) $("ai-snippet-json").textContent =
    JSON.stringify({ mcpServers: { antidetect: { url: mcpUrl, headers: { Authorization: "Bearer <KEY>" } } } }, null, 2);
}
function wireAiCopy(btnId, elId, label) {
  const b = $(btnId);
  if (b) b.addEventListener("click", () =>
    copyText($(elId).textContent, label + " copied"));
}
wireAiCopy("btn-copy-mcp-url", "ai-mcp-url", "MCP address");
wireAiCopy("btn-copy-api-url", "ai-api-url", "API address");
wireAiCopy("btn-copy-ai-claude", "ai-snippet-claude", "Claude Code command");
wireAiCopy("btn-copy-ai-json", "ai-snippet-json", "MCP config");

async function renderApiKeys() {
  const wrap = $("api-key-list");
  let keys = [];
  try { keys = await api.apiKeys(); }
  catch (e) { wrap.innerHTML = `<div class="ps-empty">Failed to load keys (admin only).</div>`; return; }
  wrap.innerHTML = keys.length ? keys.map(k => `
    <div class="ps-group-row">
      <span class="ps-mono">${esc(k.name)}</span>
      <span class="dim">${esc(k.prefix)}&hellip;</span>
      <span>${(k.scopes || []).map(esc).join(", ")}</span>
      <span class="dim">${k.revoked ? "revoked" : "active"}</span>
      <span style="flex:1"></span>
      ${k.revoked ? "" : `<button class="ps-btn ghost" data-revoke-key="${esc(k.id)}">Revoke</button>`}
    </div>`).join("") : `<div class="ps-empty">No API keys yet.</div>`;
  wrap.querySelectorAll("[data-revoke-key]").forEach(b => b.addEventListener("click", async () => {
    if (!(await psConfirm({
      title: "Revoke this API key?",
      body: "Anything using this key will lose access immediately. This cannot be undone.",
      confirmLabel: "Revoke", danger: true,
    }))) return;
    try {
      await api.revokeApiKey(b.dataset.revokeKey);
      toast("Key revoked", "success");
    } catch (e) { toast("Revoke failed: " + (e.message || e), "error"); }
    renderApiKeys();
  }));
}

if ($("form-api-key")) $("form-api-key").addEventListener("submit", async (e) => {
  e.preventDefault();
  const name = $("api-key-name").value.trim();
  const scopes = [...document.querySelectorAll(".api-scope:checked")].map(c => c.value);
  if (!name) { markInvalid($("api-key-name"), "Key name is required."); return; }
  if (!scopes.length) { toast("Select at least one scope", "error"); return; }
  try {
    const r = await api.issueApiKey(name, scopes);
    const box = $("api-key-once");
    box.hidden = false;
    box.innerHTML = `<b>Copy now — shown only once:</b><br><span class="ps-mono">${esc(r.key)}</span>`;
    $("api-key-name").value = "";
    toast("API key issued", "success"); renderApiKeys();
  } catch (err) { toast("Issue failed: " + (err.message || err), "error"); }
});

async function renderWebhooks() {
  const wrap = $("webhook-list");
  let hooks = [];
  try { hooks = await api.listWebhooks(); }
  catch (e) { wrap.innerHTML = `<div class="ps-empty">Failed to load webhooks (admin only).</div>`; return; }
  wrap.innerHTML = hooks.length ? hooks.map(w => `
    <div class="ps-group-row">
      <span class="ps-mono">${esc(w.url)}</span>
      <span class="dim">${(w.events || []).map(esc).join(", ")}</span>
      <span style="flex:1"></span>
      <button class="ps-btn ghost" data-test-wh="${esc(w.id)}">Test</button>
      <button class="ps-btn ghost" data-del-wh="${esc(w.id)}">Delete</button>
    </div>`).join("") : `<div class="ps-empty">No webhooks yet.</div>`;
  wrap.querySelectorAll("[data-del-wh]").forEach(b => b.addEventListener("click", async () => {
    if (!(await psConfirm({
      title: "Delete this webhook?",
      body: "This cannot be undone.",
      confirmLabel: "Delete", danger: true,
    }))) return;
    try {
      await api.deleteWebhook(b.dataset.delWh);
      toast("Webhook deleted", "success");
    } catch (e) { toast("Delete failed: " + (e.message || e), "error"); }
    renderWebhooks();
  }));
  wrap.querySelectorAll("[data-test-wh]").forEach(b => b.addEventListener("click", async () => {
    try {
      const r = await api.testWebhook(b.dataset.testWh);
      toast(r.delivered ? "Test event delivered (2xx)" : "Test event failed — check the URL", r.delivered ? "success" : "error");
    } catch (err) { toast("Test failed: " + (err.message || err), "error"); }
  }));
}

if ($("form-webhook")) $("form-webhook").addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = $("webhook-url").value.trim();
  const events = [...document.querySelectorAll(".wh-event:checked")].map(c => c.value);
  if (!/^https?:\/\//.test(url)) {
    markInvalid($("webhook-url"), "Enter an http(s) webhook URL."); return;
  }
  if (!events.length) { toast("Select at least one event", "error"); return; }
  try {
    await api.registerWebhook(url, events);
    $("webhook-url").value = "";
    toast("Webhook added", "success"); renderWebhooks();
  } catch (err) { toast("Add failed: " + (err.message || err), "error"); }
});

if ($("edit-multi-tags")) $("edit-multi-tags").addEventListener("input", () => {
  // Local preview only — tags persist on Save (collectEditPayload
  // diff), so Cancel really cancels.
  const tags = $("edit-multi-tags").value.split(",")
    .map(t => t.trim()).filter(Boolean);
  setHtml("edit-multi-tags-list", tags.map(t =>
    `<span class="ps-tag">🏷 ${esc(t)}</span>`).join(" "));
});
