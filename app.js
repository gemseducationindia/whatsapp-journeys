// GEMS WhatsApp portal (GitHub Pages). Signs in with Reports Hub logins: the password opens the login's private key
// (logins.json), which opens the data the engine (wa.py, GitHub Actions) published sealed for that login on branch wa-data.
// Changes go sealed to the engine through the wa-cmd.yml job. The page never talks to the CRM.
(() => {
const LOGINS = "https://raw.githubusercontent.com/gemseducationindia/gems-team-productivity/main/logins.json";
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const enc = (s) => new TextEncoder().encode(s), utf8 = (b) => new TextDecoder().decode(b);
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const OAEP = { name: "RSA-OAEP", hash: "SHA-256" };
const n0 = (x) => Number(x || 0).toLocaleString("en-IN");
const pct = (a, b) => (b ? Math.round((a / b) * 100) + "%" : "–");
const toast = (m) => { const t = $("#toast"); t.textContent = m; t.classList.add("show"); clearTimeout(t._); t._ = setTimeout(() => t.classList.remove("show"), 3200); };
const dt = (s) => { if (!s) return ""; const d = new Date(String(s).replace(" ", "T")); return isNaN(d) ? s : d.toLocaleString("en-IN", { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" }); };
const ago = (s) => { if (!s) return ""; const d = new Date(String(s).replace(" ", "T")), m = (Date.now() - d) / 60000; if (m < 60) return Math.max(1, Math.round(m)) + " min"; if (m < 1440) return Math.round(m / 60) + " h"; return d.toLocaleDateString("en-IN", { day: "numeric", month: "short" }); };

const DATA = "https://api.github.com/repos/gemseducationindia/whatsapp-journeys/contents/data.json?ref=wa-data";
const ENGINE_PUB = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAy2IcJ4/TTVzi5e58rMx3DLUe5iOTYIrFwDO6TWDLcizvGWzR98Ks7LOrOLpy5x7EcF73+IsZFLkE1dNHPaWpCP7xmegvspWsLrvU1kgjgTID+wotjC8gSSPxJA6eu7zpNZ3ZoKLTRi93ZKSsdf23R37OPyiOyOW3imvE1jHFBb72Y589RvIcwzO4qRpNP1caT/PGYTjjvuAxCFmjAuRL3NBtHWBzs3dzezr0qFtq25esDapO+T9grairw0tPuQ2+sbap6zcW5Mu/eYbkxE+OxI5unX0dsIrpySeXruQ4wQh1JWwLmlXwi0Us2eULJL2vKV16KeCfDJ9OtJ1ngJOJXQIDAQAB";
const CMD_WF = "https://api.github.com/repos/gemseducationindia/whatsapp-journeys/actions/workflows/wa-cmd.yml/dispatches";
let NAME = "", ME = null, CFG = null, TPL = [], V = null, ADM = null, PK = null, UID = "", ACCESS = null, AT = "";

async function openBox(box) {
  const w = box && box.k && box.k[UID];
  if (!w) return null;
  const k = await crypto.subtle.importKey("raw", await crypto.subtle.decrypt({ name: "RSA-OAEP" }, PK, b64(w)), "AES-GCM", false, ["decrypt"]);
  const c = b64(box.c);
  let raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: c.slice(0, 12) }, k, c.slice(12));
  if (box.z) raw = await new Response(new Blob([raw]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();
  return JSON.parse(utf8(raw));
}
let DJ = null;
// GitHub API, not raw.githubusercontent.com (that copy can be minutes old); with the portal token when this login has it
const RAW = "https://raw.githubusercontent.com/gemseducationindia/whatsapp-journeys/wa-data/data.json";
const getData = async () => {
  try { const r = await fetch(DATA + "&t=" + Date.now(), { cache: "no-store", headers: { Accept: "application/vnd.github.raw+json", ...(ACCESS && ACCESS.pat ? { Authorization: "Bearer " + ACCESS.pat } : {}) } }); if (r.ok) return r; } catch (e) {}
  return fetch(RAW + "?t=" + Date.now(), { cache: "no-store" });   // GitHub allows 60 API reads an hour per office IP without a token
};
async function loadData() {
  const r = await getData();
  if (!r.ok) throw new Error("Couldn't load the data (" + r.status + "). Try again in a minute.");
  DJ = await r.json();
  let v = null, adm = null;
  for (const bx of DJ.boxes) { if (!bx.k[UID]) continue; const o = await openBox(bx); if (o && o.inbox) v = o; else if (o) adm = o; }
  if (!v) throw new Error("This login has no access to the WhatsApp portal");
  V = v; ADM = adm; AT = DJ.at;
  ACCESS = DJ.access && DJ.access[UID] ? await openBox(DJ.access[UID]) : null;
  CFG = { role: ME.role, switch: V.settings.master_switch, rates: V.rates, territories: V.territories, statuses: V.statuses, deal_statuses: V.deal_statuses, sources: V.sources };
  ME.switch = CFG.switch;
  return V;
}
async function sealFor(obj) {
  if (!DJ || !DJ.engine) throw new Error("The engine has not published its key yet");
  const pub = await crypto.subtle.importKey("raw", b64(DJ.engine), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, eph.privateKey, 256);
  const k = await crypto.subtle.importKey("raw", await crypto.subtle.digest("SHA-256", shared), "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const c = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, enc(JSON.stringify(obj))));
  const all = new Uint8Array(12 + c.length); all.set(iv); all.set(c, 12);
  const s64 = (u8) => { let x = ""; for (let i = 0; i < u8.length; i += 8192) x += String.fromCharCode(...u8.subarray(i, i + 8192)); return btoa(x); };
  return JSON.stringify({ e: s64(new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey))), c: s64(all) });
}
// a change: sent sealed to the engine through a GitHub job; the page waits for its result in the next published data
async function send(action, data, pat, quiet) {
  pat = pat || (ACCESS && ACCESS.pat);
  if (quiet && !pat) return false;
  if (!pat) throw new Error(ME.role === "admin" ? "Changes are not set up yet: paste the GitHub token in Settings" : "Changes are not set up yet: ask an admin");
  const req = Math.random().toString(36).slice(2, 12);
  const ip = USAGE.ipNow(), loc = USAGE.locOf(ip);
  const payload = await sealFor({ ...data, action, u: UID, sig: ACCESS ? ACCESS.sig : "", req: quiet ? "" : req, name: ME.name || "", ip: ip || "", loc: loc || "", ua: navigator.userAgent.slice(0, 60) });
  if (payload.length > 60000) throw new Error("Too large to send in one go");
  const r = await fetch(CMD_WF, { method: "POST", keepalive: !!quiet && payload.length < 60000, headers: { Authorization: "Bearer " + pat, Accept: "application/vnd.github+json" }, body: JSON.stringify({ ref: "main", inputs: { data: payload } }) });
  if (quiet) return r.ok;
  if (!r.ok) throw new Error(r.status === 401 || r.status === 403 ? "The GitHub token is not valid any more: ask an admin" : "GitHub did not take the change (" + r.status + ")");
  toast("Sending… this takes about a minute");
  const t0 = Date.now();
  while (Date.now() - t0 < 240000) {
    await new Promise((s) => setTimeout(s, 6000));
    try { const j = await (await getData()).json(); if (j.done && j.done[req]) { await loadData(); const d = V.done[req] || j.done[req]; if (!d.ok) throw new Error(d.msg || "Refused"); banner(); return d.msg; } }
    catch (e) { if (e.message && !/JSON|fetch/i.test(e.message)) throw e; }
  }
  throw new Error("Still working: refresh in a minute to see the change");
}
const WRITES = ["settings", "blast_add", "usage", "journey_save", "journey_toggle", "journey_delete", "journey_enrol", "blast_create", "blast_status", "reply", "pause", "optout", "test", "template_create", "template_sync"];
const monthOk = (m, a) => (!a.created_from || m >= a.created_from.slice(0, 7)) && (!a.created_to || m <= a.created_to.slice(0, 7));
async function api(action, data = {}) {
  if (action === "settings" && data.set) { await send("settings", data); return api("settings"); }
  if (WRITES.includes(action) && action !== "settings") {
    const msg = await send(action, data);
    return { name: msg, status: msg, added: msg, total: "", checked: "", updated: "" };
  }
  if (!V) await loadData();
  switch (action) {
    case "me": return CFG;
    case "overview": return { ...V.overview[data.days || 30], meta: V.meta, rates: V.rates, switch: V.settings.master_switch, engine_log: V.engine_log, runs: V.runs_by_status };
    case "templates": return V.templates;
    case "journeys": return V.journeys;
    case "journey_runs": return V.journey_runs[data.name] || [];
    case "blasts": return V.blasts;
    case "inbox": return V.inbox;
    case "thread": return V.threads[data.phone] || { msgs: [], lead: null, runs: [], opted_out: 0, window_open: 0 };
    case "contacts": { const q = String(data.q || "").toLowerCase().trim(); return V.contacts.filter((c) => !q || (c.lead_name + " " + c.phone10 + " " + c.name).toLowerCase().includes(q)).slice(0, 300); }
    case "settings": return { ...V.settings, last_engine: V.last_engine, engine_log: V.engine_log, optouts: V.optouts, access: ME.role === "admin" && ADM ? ADM.access.map((a) => ({ label: a.role === "campus" ? a.campuses.map((t) => short(t)).join(", ") : a.role === "admin" ? "Admin login" : "All campuses login", role: a.role, last_seen: null })) : [], pat_set: ADM && ADM.pat_set };
    case "audience": {
      const a = data.audience || {}, T = new Set(a.campuses || []), S = new Set(a.statuses || []), K = new Set(a.skip_sources || []);
      let n = 0; const bc = {};
      for (const [t, st, src, m, c] of V.audience) {
        if (T.size && !T.has(t)) continue; if (S.size ? !S.has(st) : ["Lost", "Junk"].includes(st)) continue;
        if (K.has(src) || !monthOk(m, a)) continue; n += c; bc[t] = (bc[t] || 0) + c;
      }
      const cat = (V.templates.find((x) => x.name === data.template) || {}).category;
      return { count: n, cost: Math.round(n * (cat === "MARKETING" ? V.rates.MARKETING : V.rates.UTILITY)), by_campus: bc };
    }
  }
  throw new Error("Unknown action");
}
const safe = (fn) => async (...a) => { try { return await fn(...a); } catch (e) { toast(e.message); } };

// ---------------- sign in (same logins as the Reports Hub) ----------------
// one session for every hub page on gemseducationindia.github.io: signing in on the Reports Hub signs in here too, and back
const SESSION = "gems-productivity-session";
const store = { get() { try { return JSON.parse(localStorage.getItem(SESSION)); } catch (e) { return null; } }, set(v) { try { localStorage.setItem(SESSION, JSON.stringify(v)); } catch (e) {} }, clear() { try { localStorage.removeItem(SESSION); } catch (e) {} } };
const toB64 = (u) => { let x = ""; for (const c of new Uint8Array(u)) x += String.fromCharCode(c); return btoa(x); };
async function unlock(uid, e, raw) {
  const kek = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
  const kb = b64(e.key);
  const inner = JSON.parse(utf8(await crypto.subtle.decrypt({ name: "AES-GCM", iv: kb.slice(0, 12) }, kek, kb.slice(12))));
  PK = await crypto.subtle.importKey("pkcs8", b64(inner.pk), OAEP, false, ["decrypt"]);
  NAME = inner.name || "";
  if (e.campuses === "agency-tmp") return;
  if (e.service || (e.campuses === "central" && !e.manager && !e.admin)) throw new Error("This login has no access to the WhatsApp portal");
  UID = uid;
  ME = { name: NAME, role: e.admin ? "admin" : e.campuses === "counsellor" ? "counsellor" : (e.campuses === "all" || (e.campuses === "central" && e.manager)) ? "all" : "campus", scope: Array.isArray(e.campuses) ? e.campuses : "all" };
}
const AUDIT_LOGINS = "https://raw.githubusercontent.com/gemseducationindia/gems-marketing-audit/main/logins.json", AUDIT_SESSION = "gems-audit-session";   // marketing agency logins
const isAgency = (e) => e && !e.hub && !e.admin && !e.service;
async function unlockAgency(uid, e, raw) {
  await unlock(uid, { ...e, campuses: "agency-tmp" }, raw);
  UID = uid;
  ME = { name: NAME, role: "agency", scope: Array.isArray(e.campuses) ? e.campuses : "all" };
}
async function signIn(user, pass) {
  const uid = hex(await crypto.subtle.digest("SHA-256", enc("gems-productivity:" + user.trim().toLowerCase()))).slice(0, 32);
  const L = await (await fetch(LOGINS + "?t=" + Date.now(), { cache: "no-store" })).json();
  const e = L[uid];
  if (!e) {   // not a hub login: a marketing agency login?
    const au = hex(await crypto.subtle.digest("SHA-256", enc("gems-audit:" + user.trim().toLowerCase()))).slice(0, 32);
    const A = await (await fetch(AUDIT_LOGINS + "?t=" + Date.now(), { cache: "no-store" })).json(), ae = A[au];
    if (!isAgency(ae)) throw new Error("Username or password is wrong");
    let raw;
    try { const base = await crypto.subtle.importKey("raw", enc(pass), "PBKDF2", false, ["deriveBits"]); raw = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: b64(ae.salt), iterations: ae.iter, hash: "SHA-256" }, base, 256); await unlockAgency(au, ae, raw); }
    catch (err) { throw new Error("Username or password is wrong"); }
    if (!NAME) NAME = ME.name = user.trim();
    await loadData();
    try { localStorage.setItem(AUDIT_SESSION, JSON.stringify({ u: au, k: toB64(raw) })); } catch (x) {}
    return NAME;
  }
  let raw;
  try {
    const base = await crypto.subtle.importKey("raw", enc(pass), "PBKDF2", false, ["deriveBits"]);
    raw = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: b64(e.salt), iterations: e.iter, hash: "SHA-256" }, base, 256);
    await unlock(uid, e, raw);
  } catch (err) { throw new Error(/no access/.test(err.message) ? err.message : "Username or password is wrong"); }
  if (!NAME) NAME = ME.name = user.trim();
  await loadData();
  store.set({ u: uid, k: toB64(raw) });
  return NAME;
}
function signOut() {
  if (ME) { USAGE.log("signout"); USAGE.flush(true); }
  store.clear(); if (ME && ME.role === "agency") try { localStorage.removeItem(AUDIT_SESSION); } catch (x) {}
  PK = null; V = null; ME = null; UID = ""; ACCESS = null; $("#app").hidden = true; $("#gate").hidden = false;
}
$("#signin").addEventListener("submit", async (ev) => {
  ev.preventDefault(); $("#err").textContent = ""; const b = $("#go"); b.disabled = true; b.textContent = "Signing in…";
  try { const u = await signIn($("#user").value, $("#pass").value); $("#pass").value = ""; await start(u); }
  catch (e) { $("#err").textContent = e.message; }
  b.disabled = false; b.textContent = "Sign in";
});
$("#signout").addEventListener("click", signOut);

const TABS = { counsellor: ["inbox"], agency: ["leadgen"], campus: ["dash", "inbox", "blasts", "journeys", "templates"], all: ["dash", "inbox", "blasts", "journeys", "templates"], admin: ["dash", "inbox", "blasts", "journeys", "templates", "leadgen", "settings", "usage"] };
let POLL = null;
async function start(user) {
  $("#splash").hidden = true; $("#gate").hidden = true; $("#app").hidden = false;
  USAGE.start();
  const tabs = TABS[ME.role] || TABS.campus;
  $("#mename").innerHTML = `<b>${esc(user)}</b> · ${esc({ admin: "Admin", all: "All campuses", counsellor: "Counsellor", agency: "Marketing" + (Array.isArray(ME.scope) ? " · " + ME.scope.map(short).join(", ") : ""), campus: (Array.isArray(ME.scope) ? ME.scope : []).map(short).join(", ") }[ME.role] || "")}`;
  $$("#nav .tab").forEach((b) => (b.hidden = !tabs.includes(b.dataset.v)));
  banner();
  const v = (location.hash || "").slice(1);
  go(tabs.includes(v) ? v : tabs[0]);
  inboxBadge();
  clearInterval(POLL);
  POLL = setInterval(async () => { try { const old = AT; await loadData(); if (AT !== old) { banner(); inboxBadge(); const cur = (location.hash || "#dash").slice(1); if (["dash", "inbox"].includes(cur)) (loaders[cur] || (() => {}))(); } } catch (e) {} }, 120000);
}
function banner() {
  const b = $("#banner");
  const off = !V.settings.master_switch && !["counsellor", "agency"].includes(ME.role), wr = !ACCESS;
  b.hidden = !off && !wr;
  b.textContent = (off ? "Master switch is OFF: journeys and WhatsApp blasts send nothing. " : "") + (wr ? (ME.role === "counsellor" ? "View only for now: replies from this page are not switched on yet." : ME.role === "agency" ? "View only for now: saving changes is not switched on yet. Ask the GEMS admin." : "View only for now: changes are not set up yet.") : "") + "  Data as of " + dt(AT) + ".";
}

// ---------------- navigation ----------------
const loaders = {};
function go(v) {
  if (ME) USAGE.log("tab", v);
  $$("#nav .tab").forEach((b) => b.classList.toggle("on", b.dataset.v === v));
  $$("#main > section").forEach((s) => (s.hidden = s.dataset.p !== v));
  history.replaceState(null, "", "#" + v);
  (loaders[v] || (() => {}))();
}
$("#nav").addEventListener("click", (e) => { const b = e.target.closest(".tab"); if (b) go(b.dataset.v); });
// segmented controls: one "on" button per group
const seg = (id, fn) => $(id).addEventListener("click", (e) => { const b = e.target.closest(".pp"); if (!b) return; $$(".pp", $(id)).forEach((x) => x.classList.toggle("on", x === b)); fn(b); });
const segVal = (id, k) => ($(".pp.on", $(id)) || {}).dataset?.[k] ?? "";

// ---------------- dashboard ----------------
loaders.dash = safe(async () => {
  $("#dfresh").textContent = "Loading…";
  const d = await api("overview", { days: +segVal("#ddays", "d") || 30 });
  const by = (t, s) => d.by.filter((x) => x.type === t && (!s || s.includes(x.status))).reduce((a, x) => a + x.n, 0);
  const sent = by("Outgoing"), dlv = by("Outgoing", ["delivered", "read"]), rd = by("Outgoing", ["read"]), fl = by("Outgoing", ["failed"]), inc = by("Incoming");
  const cost = d.cats.reduce((a, c) => a + c.n * (c.cat === "MARKETING" ? d.rates.MARKETING : c.cat === "SERVICE" ? 0 : d.rates.UTILITY), 0);
  const runs = Object.fromEntries(d.runs.map((r) => [r.status, r.n]));
  $("#kpis").innerHTML = [[n0(sent), "Sent", "c"], [pct(dlv, sent), "Delivered", "c"], [pct(rd, sent), "Read", "g"], [n0(fl), "Failed", "r"], [n0(inc), "Parent replies", "w"], [n0(runs.Active || 0), "Parents in journeys", ""], ["₹" + n0(Math.round(cost)), "Meta charges (est.)", ""]]
    .map(([b, s, c]) => `<div class="kpi ${c}"><b>${esc(b)}</b><span>${esc(s)}</span></div>`).join("");
  const mx = Math.max(1, ...d.daily.map((x) => Math.max(+x.sent, +x.inc)));
  $("#chart").innerHTML = d.daily.map((x) => `<div class="col" data-t="${esc(x.d)}\nSent ${x.sent} · read ${x.rd} · failed ${x.fl}\nReplies ${x.inc}"><i style="height:${(x.rd / mx) * 100}%;background:#00A3E0"></i><i style="height:${((x.dlv - x.rd) / mx) * 100}%;background:#9ED8F0"></i><i style="height:${((x.sent - x.dlv - x.fl) / mx) * 100}%;background:#D2D2D7"></i><i style="height:${(x.fl / mx) * 100}%;background:#F1A8A5"></i></div>`).join("") || '<p class="muted">No messages in this period.</p>';
  $("#chart").insertAdjacentHTML("afterend", $("#chart").nextElementSibling?.classList.contains("legend") ? "" : '<div class="legend"><span style="--c:#00A3E0">Read</span><span style="--c:#9ED8F0">Delivered</span><span style="--c:#D2D2D7">Sent</span><span style="--c:#F1A8A5">Failed</span></div>');
  const m = d.meta || {};
  const q = { GREEN: "ok", YELLOW: "warn", RED: "bad" }[m.quality] || "";
  $("#meta").innerHTML = m.error ? `<p class="muted">Meta did not answer: ${esc(m.error)}</p>` : `<dl class="kv"><dt>Number</dt><dd>${esc(m.phone)}</dd><dt>Display name</dt><dd>${esc(m.name)} <span class="pill">${esc(m.name_status || "")}</span></dd><dt>Quality</dt><dd><span class="pill ${q}">${esc(m.quality)}</span></dd><dt>Daily limit</dt><dd>${esc(String(m.tier || "").replace("TIER_", "").replace("K", ",000"))} new conversations</dd><dt>Throughput</dt><dd>${esc(m.throughput || "")}</dd><dt>Engine</dt><dd>${d.switch ? '<span class="pill ok">On</span>' : '<span class="pill warn">Master switch off</span>'} <span class="small muted">${esc(d.engine_log || "")}</span></dd></dl>`;
  $("#ttop").innerHTML = "<tr><th>Template</th><th class=num>Sent</th><th class=num>Delivered</th><th class=num>Read</th><th class=num>Failed</th></tr>" + d.top.map((t) => `<tr><td>${esc(String(t.template).replace(/-(en)?$/, ""))}</td><td class=num>${n0(t.sent)}</td><td class=num>${pct(t.dlv, t.sent)}</td><td class=num>${pct(t.rd, t.sent)}</td><td class=num>${n0(t.fl)}</td></tr>`).join("");
  $("#tcamp").innerHTML = "<tr><th>Campus</th><th class=num>Sent</th><th class=num>Replies</th></tr>" + d.camp.map((c) => `<tr><td>${esc(c.t)}</td><td class=num>${n0(c.sent)}</td><td class=num>${n0(c.inc)}</td></tr>`).join("");
  $("#dfresh").textContent = "Updated " + new Date().toLocaleTimeString("en-IN", { hour: "numeric", minute: "2-digit" });
});
seg("#ddays", () => loaders.dash());
$("#drefresh").addEventListener("click", () => loaders.dash());

// ---------------- inbox ----------------
let CONVS = [], CUR = null;
const waiting = (c) => (c.unread ?? (c.last_msg && c.last_msg.type === "Incoming" ? 1 : 0)) > 0;   // parent wrote last, nobody has answered yet
const initials = (s) => String(s || "?").replace(/[^A-Za-z0-9 ]/g, "").trim().split(/\s+/).slice(0, 2).map((w) => w[0]).join("").toUpperCase() || "#";
async function inboxBadge() { try { CONVS = await api("inbox"); const n = CONVS.filter(waiting).length; $("#inbadge").textContent = n ? (n > 99 ? "99+" : n) : ""; $("#inbadge").title = n + " chats waiting for a reply"; } catch (e) {} }
loaders.inbox = safe(async () => { CONVS = await api("inbox"); renderConvs(); if (CUR) openThread(CUR); else emptyChat(); });
const emptyChat = () => { $("#chhead").innerHTML = '<span class="muted">Pick a conversation</span>'; $("#msgs").innerHTML = `<div class="empty"><img src="logo.png" alt=""><b>GEMS WhatsApp inbox</b><span>${n0(CONVS.length)} chats with a parent message in the last 30 days · ${n0(CONVS.filter(waiting).length)} waiting for a reply</span></div>`; $("#cside").innerHTML = ""; $("#cin").disabled = true; };
function renderConvs() {
  const q = $("#cvq").value.trim().toLowerCase(), f = segVal("#cvf", "f");
  const rows = CONVS.filter((c) => (!q || (c.ph + " " + (c.info?.lead_name || "")).toLowerCase().includes(q)) && (!f || (f === "unread" ? waiting(c) : f === "paused" ? c.paused : (Date.now() - new Date(String(c.last_in).replace(" ", "T"))) < 864e5)));
  $("#convs").innerHTML = rows.map((c) => { const lm = c.last_msg || {}, w = waiting(c), nm = c.info?.lead_name || "+91 " + c.ph;
    return `<div class="conv ${c.ph === CUR ? "sel" : ""} ${w ? "new" : ""}" data-ph="${esc(c.ph)}"><span class="av">${esc(initials(c.info?.lead_name || ""))}</span><div><div class="r"><b>${esc(nm)}</b><span class="t">${ago(c.last)}</span></div><div class="m"><span>${lm.type === "Outgoing" ? "You: " : ""}${esc(lm.message || (lm.template ? "Template · " + String(lm.template).replace(/-(en)?$/, "") : "Media"))}</span>${w ? `<i class="unread" title="Messages waiting for a reply">${c.unread || 1}</i>` : ""}</div><div class="tags">${c.info ? `<span class="pill">${esc(short(c.info.territory))}</span>` : '<span class="pill">No lead</span>'}${c.paused ? '<span class="pill warn">Journey paused</span>' : ""}${c.opted_out ? '<span class="pill bad">Opted out</span>' : ""}</div></div></div>`; }).join("") || '<p class="muted pad">No conversations.</p>';
}
const short = (t) => String(t || "").replace("GEMS Millennium School - ", "GMS ").replace("GEMS School of Excellence - ", "GSE ").replace("GEMS Modern Academy - ", "GMA ");
$("#cvq").addEventListener("input", renderConvs); seg("#cvf", renderConvs);
$("#convs").addEventListener("click", (e) => { const c = e.target.closest("[data-ph]"); if (c) openThread(c.dataset.ph); });
const openThread = safe(async (ph) => {
  CUR = ph; renderConvs();
  const t = await api("thread", { phone: ph });
  const L = t.lead;
  $("#chhead").innerHTML = `<span class="av">${esc(initials(L?.lead_name || ""))}</span><div><b>${esc(L?.lead_name || "+91 " + ph)}</b><div class="muted small">+91 ${esc(ph)}</div></div><span style="margin-left:auto"></span>${t.window_open ? '<span class="pill ok">Reply window open</span>' : '<span class="pill">Window closed: template only</span>'}`;
  let last = "";
  $("#msgs").innerHTML = t.msgs.map((m) => { const d = String(m.creation).slice(0, 10); const day = d !== last ? `<div class="day">${new Date(d).toLocaleDateString("en-IN", { weekday: "short", day: "numeric", month: "short" })}</div>` : ""; last = d;
    const who = m.type === "Outgoing" ? (String(m.bulk_message_reference || "").startsWith("waj:") ? "Journey" : String(m.bulk_message_reference || "").startsWith("wab:") ? "WhatsApp blast" : m.owner && m.owner !== "Guest" ? m.owner.split("@")[0] : "") : "";
    const body = m.message || (m.template ? "📄 " + String(m.template).replace(/-(en)?$/, "") : "[" + (m.content_type || "message") + "]");
    return day + `<div class="bubble ${m.type === "Outgoing" ? "me" : ""}">${esc(body)}<div class="meta">${esc(who)} ${new Date(String(m.creation).replace(" ", "T")).toLocaleTimeString("en-IN", { hour: "numeric", minute: "2-digit" })} ${m.type === "Outgoing" ? esc(m.status === "read" ? "✓✓ read" : m.status === "delivered" ? "✓✓" : m.status === "failed" ? "failed" : "✓") : ""}</div></div>`; }).join("");
  $("#msgs").scrollTop = 1e9;
  $("#cin").disabled = !t.window_open; $("#cin").placeholder = t.window_open ? "Reply to the parent" : (ME.role === "counsellor" ? "24-hour window closed: reply once the parent writes again" : "24-hour window closed: send a template from WhatsApp blast or a journey");
  $("#cside").innerHTML = L ? `<h3>${esc(L.lead_name)}</h3><a class="btn sm dark" style="margin-bottom:14px" href="https://gemseducation.m.frappe.cloud/crm/leads/${esc(L.name)}" target="_blank" rel="noopener">Open lead in CRM ↗</a><dl class="kv"><dt>Lead</dt><dd><a href="https://gemseducation.m.frappe.cloud/crm/leads/${esc(L.name)}" target="_blank" rel="noopener">${esc(L.name)} ↗</a></dd><dt>Campus</dt><dd>${esc(short(L.territory))}</dd><dt>Status</dt><dd>${esc(L.status)}</dd><dt>Owner</dt><dd>${esc((L.lead_owner || "").split("@")[0])}</dd><dt>Source</dt><dd>${esc(L.source || "")}</dd></dl>` : `<p class="muted">No CRM lead linked to this number.</p>`;
  $("#cside").innerHTML += `<h4>Journeys</h4>` + (t.runs.length ? t.runs.map((r) => `<div class="small" style="margin-bottom:6px">${esc(r.title || r.journey)} <span class="pill ${r.status === "Active" ? "ok" : r.status === "Paused" ? "warn" : ""}">${esc(r.status)}</span></div>`).join("") : '<p class="muted small">Not in any journey.</p>') +
    `<div style="display:grid;gap:6px;margin-top:14px">${t.runs.some((r) => r.status === "Active") ? '<button class="btn sm" data-act="pause">Pause journeys for this parent</button>' : ""}${t.runs.some((r) => r.status === "Paused") ? '<button class="btn sm" data-act="resume">Resume journeys</button>' : ""}${t.opted_out ? '<span class="pill">Opted out of WhatsApp</span>' : '<button class="btn sm red" data-act="optout">Mark as opted out</button>'}</div>`;
});
$("#cside").addEventListener("click", safe(async (e) => { const b = e.target.closest("[data-act]"); if (!b) return; const a = b.dataset.act;
  if (a === "pause" || a === "resume") await api("pause", { phone: CUR, on: a === "pause" ? 1 : 0 });
  if (a === "optout") { if (!(await confirmBox("Mark this parent as opted out? Journeys and WhatsApp blasts will never message them."))) return; await api("optout", { phone: CUR, on: 1 }); }
  toast("Saved"); openThread(CUR); }));
$("#compose").addEventListener("submit", safe(async (e) => { e.preventDefault(); const v = $("#cin").value.trim(); if (!v || !CUR) return; $("#cin").value = ""; await api("reply", { phone: CUR, text: v }); toast("Sent. Any journey for this parent is paused."); openThread(CUR); }));

// ---------------- templates ----------------
const FIELDS = [["gems_wa_parent", "Parent name"], ["gems_wa_child", "Child name"], ["gems_wa_grade", "Grade"], ["gems_wa_year", "Academic year"], ["gems_wa_campus", "Campus name"], ["gems_wa_address", "Campus address"], ["gems_wa_map", "Map link"], ["gems_wa_counsellor", "Counsellor"], ["gems_wa_phone", "Counsellor phone"], ["gems_wa_visit", "Visit date/time"], ["gems_wa_callback", "Callback time"], ["gems_wa_fees", "Fees"], ["gems_wa_valid_until", "Offer valid until"], ["gems_wa_docs", "Documents pending"]];
const fillBody = (body, samples) => esc(body).replace(/\{\{(\d+)\}\}/g, (m, i) => `<span class="var">${esc((samples || [])[i - 1] || "{{" + i + "}}")}</span>`);
const btnsHTML = (bs) => (bs || []).length ? `<div class="btns">${bs.map((b) => `<span>${esc(b.button_label || b)}</span>`).join("")}</div>` : "";
const bubbleHTML = (t, samples) => `<div class="bubble">${t.header ? `<span class="hd">${esc(t.header)}</span>` : ""}${fillBody(t.template || "", samples)}${t.footer ? `<span class="ft">${esc(t.footer)}</span>` : ""}</div>${btnsHTML(t.buttons)}`;
const tplLabel = (t) => t.template_name || String(t.name).replace(/-(en)?$/, "");
async function loadTpl() { TPL = await api("templates"); return TPL; }
const TSTAT = (s) => (s === "APPROVED" ? "APPROVED" : /REJECT|DISABLED|PAUSED/.test(s || "") ? "REJECTED" : "PENDING");
const TSTATN = { APPROVED: "Approved", PENDING: "Pending", REJECTED: "Rejected" };
loaders.templates = safe(async () => {
  await loadTpl();
  const cnt = { "": TPL.length }; TPL.forEach((t) => (cnt[TSTAT(t.status)] = (cnt[TSTAT(t.status)] || 0) + 1));
  const cur = segVal("#tst", "s");
  $("#tst").innerHTML = [["", "All"], ["APPROVED", "Approved"], ["PENDING", "Pending"], ["REJECTED", "Rejected"]].filter(([k]) => !k || cnt[k]).map(([k, l]) => `<button class="pp ${k === cur ? "on" : ""}" data-s="${k}">${l} <i>${cnt[k] || 0}</i></button>`).join("");
  drawTpl();
});
function drawTpl() {
  const q = $("#tq").value.trim().toLowerCase(), s = segVal("#tst", "s"), c = segVal("#tcat", "c");
  const list = TPL.filter((t) => (!q || (tplLabel(t) + " " + (t.template || "")).toLowerCase().includes(q)) && (!s || TSTAT(t.status) === s) && (!c || t.category === c))
    .sort((a, b) => (TSTAT(a.status) !== TSTAT(b.status) ? (TSTAT(a.status) === "APPROVED" ? -1 : 1) : (b.sent || 0) - (a.sent || 0)));
  $("#tgrid").innerHTML = list.map((t) => { const k = TSTAT(t.status), smp = String(t.sample_values || "").split(",");
    return `<div class="tcard ${k}"><div class="tt"><b>${esc(tplLabel(t))}</b><div class="tags"><span class="pill ${k === "APPROVED" ? "ok" : k === "REJECTED" ? "bad" : "warn"}">${TSTATN[k]}</span><span class="pill ${t.category === "MARKETING" ? "warn" : "c"}">${t.category === "MARKETING" ? "Marketing" : t.category === "UTILITY" ? "Utility" : esc(t.category || "")}</span><span class="pill">₹${t.category === "MARKETING" ? CFG.rates.MARKETING : CFG.rates.UTILITY} / msg</span></div></div>
      <div class="phone">${bubbleHTML(t, smp)}</div>
      <div class="tstats"><div><b>${n0(t.sent)}</b><span>Sent</span></div><div><b>${pct(t.dlv, t.sent)}</b><span>Delivered</span></div><div><b>${pct(t.rd, t.sent)}</b><span>Read</span></div></div>
      <div class="tfoot"><span>${t.last_sent ? "Last sent " + ago(t.last_sent) + " ago" : "Not sent yet"}</span>${k === "APPROVED" && ME.role !== "campus" ? `<button class="btn sm" data-test="${esc(t.name)}">Send a test</button>` : ""}</div></div>`; }).join("") || '<p class="muted">No templates match.</p>';
}
$("#tq").addEventListener("input", drawTpl); seg("#tst", drawTpl); seg("#tcat", drawTpl);
$("#tsync").addEventListener("click", safe(async () => { const r = await api("template_sync"); toast("Template status refreshed from the CRM"); loaders.templates(); }));
$("#tgrid").addEventListener("click", safe(async (e) => { const b = e.target.closest("[data-test]"); if (!b) return;
  const ph = await promptBox("Send a test of this template to which mobile number? It uses the CRM test lead's details.", "10-digit mobile"); if (!ph) return;
  await api("test", { template: b.dataset.test, phone: ph }); toast("Test sent to " + ph); }));
$("#newt").addEventListener("click", () => {
  if (ME.role === "campus") return toast("Ask an admin login to create templates");
  const f = $("#tform"); f.hidden = !f.hidden; if (f.hidden) return;
  f.innerHTML = `<div class="form"><h3>New template</h3><div class="row"><div><label>Name (lowercase, _ only)</label><input id="tn" placeholder="gems_open_house_invite"></div><div><label>Category</label><select id="tc"><option value="UTILITY">Utility (₹${CFG.rates.UTILITY}): updates about an enquiry</option><option value="MARKETING">Marketing (₹${CFG.rates.MARKETING}): offers, events, greetings</option></select></div></div>
  <label>Header (optional)</label><input id="th" maxlength="60">
  <label>Body: use {{1}}, {{2}}… for details from the CRM lead</label><textarea id="tb" placeholder="Dear {{1}}, thank you for your interest in {{2}}. Our counsellor will call you shortly."></textarea>
  <div id="tvars"></div><label>Footer (optional)</label><input id="tf" maxlength="60" placeholder="GEMS Education">
  <label>Buttons (optional, up to 3)</label><div id="tbtns"></div><button class="btn sm" id="tbadd" type="button">+ Add button</button>
  <h3 style="margin-top:16px">Preview</h3><div class="phone" id="tprev"></div>
  <div style="display:flex;gap:8px;margin-top:14px"><button class="btn dark" id="tsubmit" type="button">Submit to Meta</button><button class="btn" type="button" id="tcancel">Cancel</button></div><p class="small muted">Meta usually decides within minutes to a few hours. It rejects bodies that end with a variable.</p></div>`;
  const vars = () => [...new Set(($("#tb").value.match(/\{\{(\d+)\}\}/g) || []).map((x) => +x.replace(/\D/g, "")))].sort((a, b) => a - b);
  const draw = () => {
    const vs = vars(); const keep = $$("#tvars [data-i]").reduce((o, r) => ((o[r.dataset.i] = [$("select", r).value, $("input", r).value]), o), {});
    $("#tvars").innerHTML = vs.map((i) => `<div class="row" data-i="${i}"><div><label>{{${i}}} comes from</label><select>${FIELDS.map(([k, l]) => `<option value="${k}" ${keep[i]?.[0] === k ? "selected" : ""}>${l}</option>`).join("")}</select></div><div><label>Sample for Meta</label><input value="${esc(keep[i]?.[1] || "")}" placeholder="e.g. Priya Sharma"></div></div>`).join("");
    prev();
  };
  const prev = () => { const s = $$("#tvars [data-i] input").map((x) => x.value); $("#tprev").innerHTML = bubbleHTML({ header: $("#th").value, template: $("#tb").value, footer: $("#tf").value, buttons: $$("#tbtns .row").map((r) => $("[data-k=text]", r).value || "Button") }, s); };
  $("#tb").addEventListener("input", draw); ["#th", "#tf"].forEach((s) => $(s).addEventListener("input", prev)); $("#tvars").addEventListener("input", prev); $("#tbtns").addEventListener("input", prev);
  $("#tbadd").onclick = () => { if ($$("#tbtns .row").length >= 3) return; $("#tbtns").insertAdjacentHTML("beforeend", `<div class="row"><div><label>Type</label><select data-k="type"><option value="reply">Quick reply</option><option value="url">Website link</option><option value="call">Call number</option></select></div><div><label>Button text</label><input data-k="text" maxlength="25"></div><div><label>Link or phone (if needed)</label><input data-k="extra"></div></div>`); prev(); };
  $("#tcancel").onclick = () => (f.hidden = true);
  $("#tsubmit").onclick = safe(async () => {
    const rows = $$("#tvars [data-i]");
    const tpl = { name: $("#tn").value, category: $("#tc").value, header: $("#th").value, body: $("#tb").value, footer: $("#tf").value,
      fields: rows.map((r) => $("select", r).value), samples: rows.map((r) => $("input", r).value),
      buttons: $$("#tbtns .row").map((r) => { const ty = $("[data-k=type]", r).value, x = $("[data-k=extra]", r).value; return { type: ty, text: $("[data-k=text]", r).value, url: ty === "url" ? x : "", phone: ty === "call" ? x : "" }; }) };
    if (tpl.samples.some((s) => !s.trim())) throw new Error("Give a sample for every variable");
    if (!(await confirmBox(`Submit "${tpl.name}" to Meta for approval? Nothing is sent to parents.`))) return;
    const r = await api("template_create", { tpl }); toast("Submitted: " + (r.status || "pending")); f.hidden = true; loaders.templates();
  });
});

// ---------------- audience picker (WhatsApp blasts + manual journeys) ----------------
function audienceForm(id) {
  const terr = CFG.territories || [];
  return `<div class="form" id="${id}"><label>Campuses</label><div class="chips">${terr.map((t) => `<label><input type="checkbox" data-a="campuses" value="${esc(t)}">${esc(short(t))}</label>`).join("")}</div>
  <label>Lead status (none = all except Lost/Junk)</label><div class="chips">${CFG.statuses.map((t) => `<label><input type="checkbox" data-a="statuses" value="${esc(t)}">${esc(t)}</label>`).join("")}</div>
  <div class="row"><div><label>Created from (month)</label><input type="month" data-a="created_from"></div><div><label>Created to (month)</label><input type="month" data-a="created_to"></div><div><label>Leave out source</label><select data-a="skip"><option value='["Physical form"]'>Physical form (bulk imports)</option><option value="[]">Nothing</option></select></div></div></div>`;
}
const readAudience = (id) => { const r = $("#" + id), a = { campuses: [], statuses: [] };
  $$("[data-a=campuses]:checked", r).forEach((x) => a.campuses.push(x.value)); $$("[data-a=statuses]:checked", r).forEach((x) => a.statuses.push(x.value));
  a.created_from = $("[data-a=created_from]", r).value; a.created_to = $("[data-a=created_to]", r).value; a.skip_sources = JSON.parse($("[data-a=skip]", r).value); return a; };

// ---------------- WhatsApp blast ----------------
const hasVars = (t) => /\{\{\d+\}\}/.test((t.template || "") + (t.header || "")) || !!String(t.field_names || "").trim();
function parseNumbers(text) {
  const out = new Set();
  for (const line of String(text).split(/\r?\n/)) for (const cell of line.split(/[,;\t]/)) {
    const d = cell.replace(/\D/g, ""); if (d.length >= 10 && d.length <= 13) { out.add(d.slice(-10)); break; }
  }
  return [...out].filter((x) => /^[6-9]\d{9}$/.test(x));
}
loaders.blasts = safe(async () => {
  const r = await api("blasts");
  $("#tbl").innerHTML = "<tr><th>WhatsApp blast</th><th>Audience</th><th>Template</th><th>Status</th><th>When</th><th class=num>Numbers</th><th class=num>Sent</th><th class=num>Delivered</th><th class=num>Read</th><th class=num>Failed</th><th>By</th><th></th></tr>" + r.map((b) => { const l = b.live || {};
    return `<tr><td><b>${esc(b.title)}</b>${b.note ? `<div class="small" style="color:#B26A00">${esc(b.note)}</div>` : ""}</td><td class="small">${b.source === "csv" ? "Uploaded list" + (b.new_numbers ? ` (${n0(b.new_numbers)} new)` : "") : "CRM leads"}</td><td class="small">${esc(String(b.template).replace(/-(en)?$/, ""))}</td><td><span class="pill ${b.status === "Done" ? "ok" : b.status === "Sending" ? "c" : b.status === "Cancelled" ? "" : "warn"}">${esc(b.status)}</span></td><td class="small">${b.scheduled_at ? dt(b.scheduled_at) : b.status === "Draft" ? "" : "As soon as possible"}</td><td class=num>${n0(b.total)}</td><td class=num>${n0(l.n || 0)}</td><td class=num>${pct(l.dlv, l.n)}</td><td class=num>${pct(l.rd, l.n)}</td><td class=num>${n0(l.fl || 0)}</td><td class="small muted">${esc(b.created_by_login || "")}</td><td>${b.status === "Draft" && ME.role !== "campus" ? `<button class="btn sm dark" data-sched="${esc(b.name)}">Schedule</button> ` : ""}${["Draft", "Scheduled", "Sending"].includes(b.status) ? `<button class="btn sm red" data-cancel="${esc(b.name)}">Cancel</button>` : ""}</td></tr>`; }).join("");
  if (!r.length) $("#tbl").innerHTML += '<tr><td colspan="12" class="muted">No WhatsApp blasts yet.</td></tr>';
});
$("#tbl").addEventListener("click", safe(async (e) => { const s = e.target.closest("[data-sched]"), c = e.target.closest("[data-cancel]");
  if (s) { if (!(await confirmBox("Schedule this WhatsApp blast? It starts at the next 10-minute run (9 am-7 pm) once the master switch is on."))) return; await api("blast_status", { name: s.dataset.sched, status: "Scheduled" }); }
  if (c) { if (!(await confirmBox("Cancel this WhatsApp blast? Messages already sent stay sent."))) return; await api("blast_status", { name: c.dataset.cancel, status: "Cancelled" }); }
  loaders.blasts(); }));
$("#newblast").addEventListener("click", safe(async () => {
  const f = $("#blastform"); f.hidden = !f.hidden; if (f.hidden) return;
  if (!TPL.length) await loadTpl();
  const ok = TPL.filter((t) => t.status === "APPROVED");
  let NUMS = [];
  f.innerHTML = `<div class="form"><h3>New WhatsApp blast</h3><div class="row"><div><label>Name</label><input id="bt" placeholder="Kalyan open house, Jan"></div><div><label>Template (approved)</label><select id="btpl">${ok.map((t) => `<option value="${esc(t.name)}">${esc(tplLabel(t))} · ${esc((t.category || "").toLowerCase())}${hasVars(t) ? "" : " · no details"}</option>`).join("")}</select></div><div><label>Send at (blank = as soon as possible)</label><input type="datetime-local" id="bwhen"></div></div>
  <div class="phone" id="bprev"></div>
  <label>Who gets it</label><div class="chips"><label><input type="radio" name="bsrc" value="crm" checked> Existing lead base (CRM)</label><label><input type="radio" name="bsrc" value="csv"> New lead base: upload a CSV of numbers</label></div>
  <div id="bcrm">${audienceForm("baud")}</div>
  <div id="bcsv" hidden><div class="form"><label>CSV file (one number per row; other columns are ignored)</label><input type="file" id="bfile" accept=".csv,.txt,text/csv"><label>Or paste numbers</label><textarea id="bpaste" placeholder="9876543210&#10;9123456780"></textarea><p class="small muted" id="bcsvinfo">Numbers already in the CRM use their lead's details. New numbers can only get a template marked "no details".</p></div></div>
  <div style="display:flex;gap:8px;align-items:center;margin-top:14px;flex-wrap:wrap"><button class="btn" type="button" id="bcount">Count</button><span id="bres" class="muted"></span><span style="flex:1"></span><button class="btn" type="button" id="bdraft">Save as draft</button>${ME.role !== "campus" ? '<button class="btn dark" type="button" id="bgo">Schedule WhatsApp blast</button>' : ""}</div>
  <p class="small muted">Leaves out opted-out parents and repeat numbers (CRM: also Lost and Junk). ${ME.role === "campus" ? "Your blast is saved as a draft for an admin to schedule." : ""}</p></div>`;
  const src = () => $("input[name=bsrc]:checked").value;
  $$("input[name=bsrc]").forEach((r) => r.addEventListener("change", () => { $("#bcrm").hidden = src() !== "crm"; $("#bcsv").hidden = src() !== "csv"; $("#bres").textContent = ""; }));
  const csvNote = () => { const t = ok.find((x) => x.name === $("#btpl").value); $("#bcsvinfo").textContent = `${n0(NUMS.length)} valid mobile numbers found.` + (t && hasVars(t) ? " This template fills lead details, so numbers not in the CRM will be skipped: pick a template marked “no details” to reach them." : " Numbers already in the CRM keep their lead link."); };
  const readNums = async () => { const fl = $("#bfile").files[0]; NUMS = parseNumbers((fl ? await fl.text() : "") + "\n" + $("#bpaste").value); csvNote(); };
  $("#bfile").addEventListener("change", readNums); $("#bpaste").addEventListener("input", readNums);
  const pv = () => { const t = ok.find((x) => x.name === $("#btpl").value); $("#bprev").innerHTML = t ? bubbleHTML(t, String(t.sample_values || "").split(",")) : ""; if (src() === "csv") csvNote(); };
  $("#btpl").onchange = pv; pv();
  const cost = (n) => { const t = ok.find((x) => x.name === $("#btpl").value) || {}; return Math.round(n * (t.category === "MARKETING" ? V.rates.MARKETING : V.rates.UTILITY)); };
  const count = async () => src() === "crm" ? await api("audience", { audience: readAudience("baud"), template: $("#btpl").value }) : { count: NUMS.length, cost: cost(NUMS.length), by_campus: {} };
  $("#bcount").onclick = safe(async () => { $("#bres").textContent = "Counting…"; const r = await count(); $("#bres").textContent = `${n0(r.count)} numbers · about ₹${n0(r.cost)} in Meta charges` + (Object.keys(r.by_campus).length ? " · " + Object.entries(r.by_campus).map(([k, v]) => short(k) + " " + v).join(", ") : ""); });
  const save = async (confirm) => {
    const w = $("#bwhen").value, csv = src() === "csv";
    if (csv && !NUMS.length) throw new Error("Upload a file or paste numbers first");
    const r0 = await count();
    if (confirm && !(await confirmBox(`Send "${String($("#btpl").value).replace(/-(en)?$/, "")}" to ${n0(r0.count)} numbers (about ₹${n0(r0.cost)})?${V.settings.master_switch ? "" : " The master switch is off, so it waits until it is switched on."}`))) return;
    const CH = 3000, chunks = csv ? Array.from({ length: Math.ceil(NUMS.length / CH) }, (_, i) => NUMS.slice(i * CH, i * CH + CH)) : [null];
    const blast = { title: $("#bt").value, template: $("#btpl").value, scheduled_at: w ? w.replace("T", " ") + ":00" : "", confirm: confirm ? 1 : 0, more: chunks.length > 1 ? 1 : 0 };
    if (csv) blast.numbers = chunks[0]; else blast.audience = readAudience("baud");
    const r = await api("blast_create", { blast });
    const id = String(r.status).split(":")[0];
    for (let i = 1; i < chunks.length; i++) { toast(`Adding numbers ${i + 1}/${chunks.length}…`); await api("blast_add", { blast: { name: id, numbers: chunks[i] } }); }
    if (chunks.length > 1 && confirm) await api("blast_status", { name: id, status: "Scheduled" });
    toast("Saved"); f.hidden = true; loaders.blasts();
  };
  $("#bdraft").onclick = safe(() => save(false)); if ($("#bgo")) $("#bgo").onclick = safe(() => save(true));
}));

// ---------------- journeys ----------------
const TRIG = { lead_created: "New lead created", lead_status: "Lead status changes to…", deal_status: "Deal status changes to…", call_not_answered: "Calls not answered (count)", inactive_days: "No activity for N days", manual: "Added by hand from an audience" };
const META = { send: ["Send WhatsApp", "#128C4A"], wait: ["Wait", "#B26A00"], cond: ["If / else", "#0077A8"], task: ["CRM task for owner", "#041E42"], status: ["Set lead status", "#041E42"], note: ["Add note to lead", "#041E42"], handoff: ["Hand to counsellor", "#B0306A"], exit: ["Exit", "#C4302B"] };
let JS = [], J = null, SEL = null;
loaders.journeys = safe(async () => {
  $("#jlist").hidden = false; $("#jedit").hidden = true; $("#jrunsv").hidden = true;
  JS = await api("journeys");
  $("#tj").innerHTML = "<tr><th>On</th><th>Journey</th><th>Starts when</th><th>Campuses</th><th class=num>Active</th><th class=num>Goal</th><th class=num>Sent</th><th class=num>Read</th><th class=num>Replied</th><th>Edited by</th></tr>" + JS.map((j, i) => { const c = JSON.parse(j.campuses || "[]"), m = j.msgs || {}, r = j.runs || {};
    return `<tr class="click" data-j="${i}"><td><button class="sw ${j.enabled ? "on" : ""}" data-sw="${i}" aria-label="On or off"></button></td><td><b>${esc(j.title)}</b></td><td class="small">${esc(TRIG[j.trigger] || j.trigger)}${j.trigger_value ? ": " + esc(j.trigger_value) : ""}</td><td class="small">${c.length ? esc(c.map(short).join(", ")) : "All"}</td><td class=num>${n0(r.Active || 0)}</td><td class=num>${n0(r.Goal || 0)}</td><td class=num>${n0(m.sent || 0)}</td><td class=num>${pct(m.rd, m.sent)}</td><td class=num>${n0(j.replied)}</td><td class="small muted">${esc(j.edited_by || "")}</td></tr>`; }).join("") || "";
  if (!JS.length) $("#tj").innerHTML += '<tr><td colspan="10" class="muted">No journeys yet. Start one with + New journey.</td></tr>';
});
$("#tj").addEventListener("click", safe(async (e) => {
  const sw = e.target.closest("[data-sw]");
  if (sw) { e.stopPropagation(); if (ME.role === "campus") return toast("Ask an admin login to switch journeys");
    const j = JS[sw.dataset.sw]; const on = !j.enabled;
    if (on && !(await confirmBox(`Switch on "${j.title}"? Parents enter from now on (no backfill).${CFG.switch ? "" : " Nothing sends until the master switch is on."}`))) return;
    await api("journey_toggle", { name: j.name, on: on ? 1 : 0 }); toast(on ? "Switched on" : "Switched off: parents in it wait"); loaders.journeys(); return; }
  const tr = e.target.closest("[data-j]"); if (tr) openJourney(JS[tr.dataset.j]);
}));
$("#newj").addEventListener("click", () => openJourney({ title: "New journey", trigger: "lead_created", trigger_value: "", campuses: "[]", skip_sources: '["Physical form"]', goal_status: "Visit Scheduled", steps: JSON.stringify([{ type: "send", template: "" }, { type: "wait", amount: 1, unit: "days", until_reply: true }, { type: "cond", check: "status_in", value: "Visit Scheduled,Visit Done", yes: [{ type: "exit" }], no: [{ type: "task", title: "Call parent: no visit booked yet" }] }]) }));
async function openJourney(j) {
  if (!TPL.length) await loadTpl();
  J = { ...j, steps: JSON.parse(j.steps || "[]"), campuses: JSON.parse(j.campuses || "[]"), skip_sources: JSON.parse(j.skip_sources || "[]") };
  $("#jlist").hidden = true; $("#jedit").hidden = false; $("#jrunsv").hidden = true; $("#jtitle").value = J.title; $("#jruns").hidden = !J.name; SEL = "trigger"; drawFlow();
}
$("#jback").addEventListener("click", () => loaders.journeys());
const nodeAt = (p) => { if (p === "trigger") return null; const [a, b, c] = String(p).split("."); return b ? J.steps[+a][b][+c] : J.steps[+a]; };
const tplName = (n) => String(n || "choose a template").replace(/-(en)?$/, "");
const describe = (n) => n.type === "send" ? ["Send " + tplName(n.template), (TPL.find((t) => t.name === n.template)?.category || "").toLowerCase()] : n.type === "wait" ? [`Wait ${n.amount || 1} ${n.unit || "days"}`, n.until_reply ? "or until the parent replies" : ""] : n.type === "cond" ? [{ status_in: "Lead status is " + (n.value || "…"), deal_status_in: "Deal status is " + (n.value || "…"), replied: "Parent replied?" }[n.check] || "Check", ""] : n.type === "task" ? [n.title || "Task", "assigned to the lead owner"] : n.type === "status" ? ["Set status " + (n.value || "…"), ""] : n.type === "note" ? ["Add note", (n.text || "").slice(0, 40)] : n.type === "handoff" ? ["Hand to counsellor", "journey pauses for this parent"] : ["Exit", ""];
function nodeHTML(n, p) { const [t, d] = describe(n); return `<div class="node ${SEL === p ? "sel" : ""}" data-n="${p}"><div class="k" style="color:${META[n.type][1]}"><span class="dot" style="background:${META[n.type][1]}"></span>${META[n.type][0]}</div><div class="t">${esc(t)}</div><div class="d">${esc(d)}</div></div>`; }
const plus = (where) => `<div class="ln"></div><button class="add" data-add="${where}" aria-label="Add a step">+</button><div class="ln"></div>`;
function drawFlow(panel = true) {
  const c = J.campuses.length ? J.campuses.map(short).join(", ") : "all campuses";
  let h = `<div class="node ${SEL === "trigger" ? "sel" : ""}" data-n="trigger"><div class="k" style="color:#7A3FD1"><span class="dot" style="background:#7A3FD1"></span>Starts when</div><div class="t">${esc(TRIG[J.trigger])}${J.trigger_value ? ": " + esc(J.trigger_value) : ""}</div><div class="d">${esc(c)}${J.goal_status ? " · goal: " + esc(J.goal_status) : ""}</div></div>`;
  J.steps.forEach((n, i) => {
    h += plus("m" + i) + nodeHTML(n, String(i));
    if (n.type === "cond") { n.yes = n.yes || []; n.no = n.no || [];
      h += '<div class="ln"></div><div class="branches">' + ["yes", "no"].map((b) => `<div class="branch"><span class="lbl ${b}">${b === "yes" ? "Yes" : "No"}</span>${n[b].map((x, k) => plus(`${i}.${b}.${k}`) + nodeHTML(x, `${i}.${b}.${k}`)).join("")}${plus(`${i}.${b}.${n[b].length}`)}<span class="small muted">${n[b].length && ["exit", "handoff"].includes(n[b][n[b].length - 1].type) ? "" : "then continues below"}</span></div>`).join("") + "</div>";
    }
  });
  h += plus("m" + J.steps.length) + '<span class="small muted">End: the parent leaves the journey</span>';
  $("#flow").innerHTML = h; if (panel) drawPanel();
}
function drawPanel() {
  const p = $("#panel");
  if (SEL === "trigger") {
    p.innerHTML = `<h3>Starts when</h3><label>Trigger</label><select id="pt">${Object.entries(TRIG).map(([k, v]) => `<option value="${k}" ${J.trigger === k ? "selected" : ""}>${v}</option>`).join("")}</select><div id="ptv"></div>
    <label>Campuses (none = all)</label><div class="chips">${(CFG.territories || []).map((t) => `<label><input type="checkbox" class="pc" value="${esc(t)}" ${J.campuses.includes(t) ? "checked" : ""}>${esc(short(t))}</label>`).join("")}</div>
    <label>Leave out these sources</label><div class="chips">${CFG.sources.map((t) => `<label><input type="checkbox" class="ps" value="${esc(t)}" ${J.skip_sources.includes(t) ? "checked" : ""}>${esc(t)}</label>`).join("")}</div>
    <label>Goal: parent leaves when lead status becomes</label><select id="pg"><option value="">No goal</option>${CFG.statuses.map((s) => `<option ${J.goal_status === s ? "selected" : ""}>${esc(s)}</option>`).join("")}</select>
    <label>Notes</label><input id="pn" value="${esc(J.notes || "")}">
    ${J.trigger === "manual" && J.name ? `<h3 style="margin-top:16px">Add parents now</h3>${audienceForm("jaud")}<button class="btn dark" id="penrol" style="margin-top:10px">Add matching parents</button>` : ""}
    <p class="small muted" style="margin-top:12px">Always: Lost/Junk and opted-out parents never enter; a parent is in one journey at a time; sends only 9 am-7 pm; replying STOP opts them out.</p>`;
    const tv = () => { const t = $("#pt").value; $("#ptv").innerHTML = t === "lead_status" ? `<label>Status</label><select id="pv">${CFG.statuses.map((s) => `<option ${J.trigger_value === s ? "selected" : ""}>${esc(s)}</option>`).join("")}</select>` : t === "deal_status" ? `<label>Deal status</label><select id="pv">${CFG.deal_statuses.map((s) => `<option ${J.trigger_value === s ? "selected" : ""}>${esc(s)}</option>`).join("")}</select>` : t === "call_not_answered" ? `<label>Unanswered calls in 14 days (and never connected)</label><input id="pv" type="number" min="1" value="${esc(J.trigger_value || 2)}">` : t === "inactive_days" ? `<label>Days with no activity</label><input id="pv" type="number" min="1" value="${esc(J.trigger_value || 30)}">` : ""; };
    tv();
    p.oninput = p.onchange = (ev) => { J.trigger = $("#pt").value; if (ev.target.id === "pt") tv(); J.trigger_value = $("#pv")?.value || ""; J.campuses = $$(".pc:checked").map((x) => x.value); J.skip_sources = $$(".ps:checked").map((x) => x.value); J.goal_status = $("#pg").value; J.notes = $("#pn").value; redrawCanvas(); };
    if ($("#penrol")) $("#penrol").onclick = safe(async () => { const r = await api("audience", { audience: readAudience("jaud") }); if (!(await confirmBox(`Add ${n0(r.count)} parents to "${J.title}"?`))) return; const x = await api("journey_enrol", { name: J.name, audience: readAudience("jaud") }); toast(`${x.added} parents added`); });
    return;
  }
  const n = nodeAt(SEL); if (!n) { p.innerHTML = ""; return; }
  let h = `<h3>${META[n.type][0]}</h3>`;
  if (n.type === "send") { const ok = TPL.filter((t) => t.status === "APPROVED"); const t = ok.find((x) => x.name === n.template);
    h += `<label>Template (approved)</label><select data-f="template"><option value="">Choose…</option>${ok.map((x) => `<option value="${esc(x.name)}" ${x.name === n.template ? "selected" : ""}>${esc(tplLabel(x))} · ${esc((x.category || "").toLowerCase())}</option>`).join("")}</select>` + (t ? `<div class="phone">${bubbleHTML(t, String(t.sample_values || "").split(","))}</div><p class="small muted">₹${t.category === "MARKETING" ? CFG.rates.MARKETING : CFG.rates.UTILITY} per message · details filled from the CRM lead</p>` : ""); }
  if (n.type === "wait") h += `<label>Wait</label><div style="display:flex;gap:8px"><input data-f="amount" type="number" min="1" value="${esc(n.amount || 1)}" style="width:90px"><select data-f="unit">${["minutes", "hours", "days"].map((u) => `<option ${n.unit === u ? "selected" : ""}>${u}</option>`).join("")}</select></div><label><input type="checkbox" data-f="until_reply" ${n.until_reply ? "checked" : ""} style="width:auto"> Move on early if the parent replies</label>`;
  if (n.type === "cond") h += `<label>Check</label><select data-f="check"><option value="status_in" ${n.check === "status_in" ? "selected" : ""}>Lead status is one of…</option><option value="deal_status_in" ${n.check === "deal_status_in" ? "selected" : ""}>Deal status is one of…</option><option value="replied" ${n.check === "replied" ? "selected" : ""}>Parent replied since the journey started</option></select>${n.check === "replied" ? "" : `<label>Statuses</label><div class="chips">${(n.check === "deal_status_in" ? CFG.deal_statuses : CFG.statuses).map((s) => `<label><input type="checkbox" class="cv" value="${esc(s)}" ${String(n.value || "").split(",").includes(s) ? "checked" : ""}>${esc(s)}</label>`).join("")}</div>`}`;
  if (n.type === "task") h += `<label>Task title</label><input data-f="title" value="${esc(n.title || "")}">`;
  if (n.type === "status") h += `<label>Set lead status to</label><select data-f="value">${CFG.statuses.map((s) => `<option ${n.value === s ? "selected" : ""}>${esc(s)}</option>`).join("")}</select>`;
  if (n.type === "note") h += `<label>Note</label><textarea data-f="text">${esc(n.text || "")}</textarea>`;
  h += `<div style="margin-top:16px"><button class="btn sm red" id="pdel">Remove step</button></div>`;
  p.innerHTML = h;
  p.oninput = p.onchange = (e) => { const f = e.target.dataset.f; if (f) n[f] = e.target.type === "checkbox" ? e.target.checked : e.target.type === "number" ? +e.target.value : e.target.value; if (e.target.classList.contains("cv")) n.value = $$(".cv:checked").map((x) => x.value).join(","); if (f === "check" || f === "template") drawPanel(); redrawCanvas(); };
  $("#pdel").onclick = () => { const [a, b, c] = SEL.split("."); if (b) J.steps[+a][b].splice(+c, 1); else J.steps.splice(+a, 1); SEL = "trigger"; drawFlow(); };
}
function redrawCanvas() { drawFlow(false); }
$("#flow").addEventListener("click", (e) => {
  const nd = e.target.closest("[data-n]"); if (nd) { SEL = nd.dataset.n; drawFlow(); return; }
  const a = e.target.closest("[data-add]"); if (a) addMenu(a);
});
function addMenu(a) {
  $(".menu")?.remove(); const m = document.createElement("div"); m.className = "menu";
  const inBranch = !a.dataset.add.startsWith("m");
  m.innerHTML = Object.keys(META).filter((t) => !(inBranch && t === "cond")).map((t) => `<button data-t="${t}"><span class="dot" style="background:${META[t][1]}"></span>${META[t][0]}</button>`).join("");
  const r = a.getBoundingClientRect(); m.style.left = r.left + scrollX + 28 + "px"; m.style.top = r.top + scrollY - 8 + "px"; document.body.appendChild(m);
  m.onclick = (e) => { const b = e.target.closest("[data-t]"); if (!b) return; const t = b.dataset.t;
    const n = { type: t, ...(t === "wait" ? { amount: 1, unit: "days", until_reply: true } : t === "cond" ? { check: "replied", value: "", yes: [], no: [] } : t === "task" ? { title: "Call parent about WhatsApp reply" } : {}) };
    const w = a.dataset.add; if (w.startsWith("m")) { J.steps.splice(+w.slice(1), 0, n); SEL = w.slice(1); } else { const [i, br, k] = w.split("."); J.steps[+i][br].splice(+k, 0, n); SEL = w; }
    m.remove(); drawFlow(); };
  setTimeout(() => document.addEventListener("click", function h(e) { if (!m.contains(e.target)) { m.remove(); document.removeEventListener("click", h); } }), 0);
}
$("#jsave").addEventListener("click", safe(async () => {
  if (ME.role === "campus") throw new Error("Ask an admin login to edit journeys");
  J.title = $("#jtitle").value.trim() || "Untitled journey";
  const bad = []; const walk = (arr) => arr.forEach((n) => { if (n.type === "send" && !n.template) bad.push("a Send step has no template"); if (n.type === "cond") { walk(n.yes || []); walk(n.no || []); } }); walk(J.steps);
  if (bad.length) throw new Error("Fix first: " + bad[0]);
  const r = await api("journey_save", { journey: { name: J.name, title: J.title, trigger: J.trigger, trigger_value: J.trigger_value, campuses: J.campuses, skip_sources: J.skip_sources, goal_status: J.goal_status, steps: J.steps, notes: J.notes } });
  J.name = r.name; $("#jruns").hidden = false; toast("Saved. Switch it on from the Journeys list when ready.");
}));
$("#jruns").addEventListener("click", safe(async () => {
  const r = await api("journey_runs", { name: J.name });
  $("#jedit").hidden = true; $("#jrunsv").hidden = false; $("#jrt").textContent = "Parents in " + J.title;
  $("#tjr").innerHTML = "<tr><th>Parent</th><th>Campus</th><th>Status</th><th>Step</th><th>Next action</th><th>Started</th><th>Log</th></tr>" + r.map((x) => `<tr><td><a href="https://gemseducation.m.frappe.cloud/crm/leads/${esc(x.lead)}" target="_blank" rel="noopener">${esc(x.lead_name || x.lead)}</a><div class="small muted">${esc(x.phone)}</div></td><td class="small">${esc(short(x.campus))}</td><td><span class="pill ${x.status === "Active" ? "ok" : x.status === "Goal" ? "c" : x.status === "Failed" ? "bad" : ""}">${esc(x.status)}</span></td><td>${esc(x.pointer)}</td><td class="small">${x.status === "Active" ? dt(x.next_at) : ""}</td><td class="small">${dt(x.started_at)}</td><td class="small muted" style="white-space:pre-line;max-width:320px">${esc((x.log || "").trim().split("\n").slice(-3).join("\n"))}</td></tr>`).join("") || '<tr><td class="muted">Nobody yet.</td></tr>';
}));
$("#jrback").addEventListener("click", () => { $("#jrunsv").hidden = true; $("#jedit").hidden = false; });

// ---------------- settings ----------------
loaders.settings = safe(async () => {
  const s = await api("settings"); const adm = ME.role === "admin";
  $("#sett").innerHTML = `<div class="form"><div style="display:flex;align-items:center;gap:12px"><button class="sw ${s.master_switch ? "on" : ""}" id="msw" ${adm ? "" : "disabled"} aria-label="Master switch"></button><div><b>Master switch</b><div class="small muted">Off = journeys and WhatsApp blasts send nothing. Inbox replies and tests still work.</div></div></div>
  <div class="row"><div><label>Send from (hour, IST)</label><input type="number" id="ss" value="${s.send_start}" ${adm ? "" : "disabled"}></div><div><label>Send until (hour, IST)</label><input type="number" id="se" value="${s.send_end}" ${adm ? "" : "disabled"}></div><div><label>Journey messages per parent per day (0 = no limit)</label><input type="number" id="sc" value="${s.daily_cap}" ${adm ? "" : "disabled"}></div><div><label>Sends per 10-minute run (batch size)</label><input type="number" id="sb" value="${s.per_run}" ${adm ? "" : "disabled"}></div></div>
  <label style="margin-top:12px">Chat journey replies come from</label><select id="srun" ${adm ? "" : "disabled"}><option value="engine" ${s.chat_runner !== "crm" ? "selected" : ""}>This tool's engine (replies at its next run, up to 10 minutes)</option><option value="crm" ${s.chat_runner === "crm" ? "selected" : ""}>CRM chat script (instant, within seconds)</option></select>
  <p class="small muted" style="margin:4px 0 0">Pick the CRM script only once it is installed in the CRM; otherwise parents get no replies.</p>
  ${adm ? '<button class="btn dark" id="ssave" style="margin-top:12px">Save</button>' : '<p class="small muted">Only admin logins can change these.</p>'}
  <p class="small muted" style="margin-top:14px">Engine: runs every 10 minutes, 9 am-7 pm. Last run ${s.last_engine ? dt(s.last_engine) : "never"}. ${esc(s.engine_log || "")}<br>Opted-out parents: ${n0(s.optouts)}</p>
  ${s.access && s.access.length ? `<h3 style="margin-top:16px">Logins with access</h3><table><tr><th>Login</th><th>Role</th><th>Last used</th></tr>${s.access.map((a) => `<tr><td>${esc(a.label)}</td><td>${esc(a.role)}</td><td class="small">${a.last_seen ? dt(a.last_seen) : "never"}</td></tr>`).join("")}</table>` : ""}</div>`;
  if (!adm) return;
  $("#sett").insertAdjacentHTML("beforeend", `<div class="form" style="margin-top:14px"><h3>Allow changes from this page</h3><p class="small muted">${s.pat_set ? "Set up. Paste a new token only to replace it." : "Not set up: the page is view only."} Needs a fine-grained GitHub token with Actions: Read and write on gemseducationindia/whatsapp-journeys only. It is shared, encrypted, with the logins above.</p><div style="display:flex;gap:8px"><input id="patin" type="password" placeholder="github_pat_…" style="flex:1"><button class="btn dark" id="patgo">Save token</button></div></div>`);
  $("#patgo").onclick = safe(async () => { const v = $("#patin").value.trim(); if (!v) return; await send("set_pat", { pat: v }, v); $("#patin").value = ""; toast("Saved. Changes now work for every login."); loaders.settings(); });
  $("#msw").onclick = safe(async () => { const on = !s.master_switch; if (!(await confirmBox(on ? "Turn the master switch ON? Switched-on journeys and scheduled broadcasts will start sending at the next run." : "Turn the master switch OFF? All automatic sending stops at once."))) return; await api("settings", { set: { master_switch: on ? 1 : 0 } }); ME.switch = CFG.switch = on ? 1 : 0; banner(); loaders.settings(); });
  $("#ssave").onclick = safe(async () => { await api("settings", { set: { send_start: +$("#ss").value, send_end: +$("#se").value, daily_cap: +$("#sc").value, per_run: +$("#sb").value, chat_runner: $("#srun").value } }); toast("Saved"); });
});


// ---------------- lead gen: chat journeys (to-and-fro WhatsApp chats that end in a lead drop). Admins + marketing agency logins, own campuses ----------------
const WA_NUMBER = "917738797874";
const LGS = { say: ["Message", "#0EA5E9", "Sends a message, then moves on"], ask: ["Question", "#8B5CF6", "Asks something the parent types (name, number…)"], pick: ["Buttons", "#25D366", "Up to 3 buttons, or a list of up to 10. Each choice can go to its own step"],
  lead: ["Lead drop", "#F59E0B", "Saves the lead with all answers so far and copies it to the Google Sheet"], human: ["Hand to counsellor", "#EF4444", "Ends the chat; the lead is marked 'wants a call now'"], end: ["End chat", "#64748B", "Last message"] };
const LGK = { text: "Any text", name: "A name", number: "A number", email: "An email", date: "A date" };
const LG_RETRY = { name: "Please type your name.", number: "Please reply with a number.", email: "Please type a valid email address.", text: "Please type your answer.", date: "Please type a date, e.g. 15 Jan." };
const LG_SOURCES = ["ADS", "WEB", "QR", "CINEMA", "EVENT"];
const LG_SRCN = { ADS: "Meta / Google ads", WEB: "Website", QR: "Posters & QR", CINEMA: "Cinema", EVENT: "Events" };
const lgPreset = (campus) => [
  { id: "s1", type: "say", text: `Hi! 👋 Welcome to ${campus || "GEMS"}. I can help you with admissions in a few quick steps.`, next: "s2" },
  { id: "s2", type: "pick", text: "What would you like help with?", save: "Interest", opts: [{ t: "Admissions 2027-28", go: "s3" }, { t: "Fee details", go: "s6" }, { t: "Book a campus visit", go: "s3" }], next: "" },
  { id: "s3", type: "ask", text: "Great! May I have your name?", save: "Parent name", kind: "name", retry: "", next: "s4" },
  { id: "s4", type: "pick", text: "Thanks {Parent name}! Which grade is your child joining in 2027-28?", save: "Grade", opts: ["Pre-Nursery", "Nursery", "KG 1", "KG 2", "Grade 1-5", "Grade 6-8", "Grade 9-12"].map((t) => ({ t, go: "" })), next: "s5" },
  { id: "s5", type: "pick", text: "When is a good time for our counsellor to call you?", save: "Call time", opts: [{ t: "Morning", go: "" }, { t: "Afternoon", go: "" }, { t: "Evening", go: "" }], next: "s7" },
  { id: "s6", type: "say", text: "Fees depend on the grade. Our counsellor will share the exact fee plan on the call.", next: "s3" },
  { id: "s7", type: "lead", text: "Thank you {Parent name}! 🎉 Our admissions counsellor will call you in the {Call time}.", next: "s8" },
  { id: "s8", type: "pick", text: "Anything else I can help with?", save: "Next step", opts: [{ t: "Talk to someone now", go: "s9" }, { t: "No, thanks", go: "s10" }], next: "" },
  { id: "s9", type: "human", text: "Connecting you to our admissions team. They will reply here shortly.", next: "" },
  { id: "s10", type: "end", text: "Thank you for choosing GEMS! 😊", next: "" }];

// chat rules: the same as wa.py's chat core (engine) and the CRM script
function lgStep(j, sess, inc) {
  const steps = {}, keys = []; j.steps.forEach((s) => { steps[s.id] = s; if (s.save) keys.push(s.save); });
  const out = [], ev = [];
  const fill = (t) => keys.reduce((a, k) => a.split("{" + k + "}").join(String(sess.ans[k] || "")), String(t || "")).replace(/  /g, " ").replace(/ !/g, "!").replace(/ ,/g, ",");
  const emit = (s, extra) => { let b = fill(s.text); if (extra) b = extra + "\n\n" + b; b = b.trim();
    if (s.type === "pick") out.push({ text: b || "Please choose:", opts: s.opts.map((o, i) => ({ id: s.id + "." + i, title: o.t })) }); else if (b) out.push({ text: b }); };
  const go = (sid) => { let n = 0;
    while (sid && steps[sid] && n++ < 25) { const s = steps[sid]; sess.at = sid; if (!sess.path.includes(sid)) sess.path.push(sid); emit(s, "");
      if (s.type === "ask" || s.type === "pick") return;
      if (s.type === "lead") { sess.lead = 1; ev.push("lead"); }
      if (s.type === "human") { sess.human = 1; ev.push("human"); break; }
      if (s.type === "end") break;
      sid = s.next || ""; }
    sess.at = ""; sess.done = 1; };
  if (!inc || !sess.at) { sess.at = ""; sess.done = 0; go(j.steps[0] ? j.steps[0].id : ""); return [out, ev]; }
  const s = steps[sess.at]; if (!s) { sess.done = 1; return [out, ev]; }
  const txt = String(inc.text || "").trim();
  if (s.type === "pick") {
    let pick = null; const bid = String(inc.id || "");
    if (bid.startsWith(s.id + ".")) { const k = bid.split(".").pop(); if (/^\d+$/.test(k) && +k < s.opts.length) pick = s.opts[+k]; }
    if (!pick && txt) { s.opts.forEach((o) => { if (o.t.toLowerCase() === txt.toLowerCase()) pick = o; }); if (!pick && /^\d+$/.test(txt) && +txt >= 1 && +txt <= s.opts.length) pick = s.opts[+txt - 1]; }
    if (!pick) { emit(s, "Please tap one of the options below 👇"); return [out, ev]; }
    if (s.save) sess.ans[s.save] = pick.t; go(pick.go || s.next || ""); return [out, ev];
  }
  if (s.type === "ask") {
    if (!lgValid(s.kind || "text", txt)) { out.push({ text: s.retry || LG_RETRY[s.kind || "text"] || "Please type your answer." }); return [out, ev]; }
    if (s.save) sess.ans[s.save] = txt.slice(0, 300); go(s.next || "");
  }
  return [out, ev];
}
function lgValid(kind, v) {
  v = String(v || "").trim(); if (!v || v.length > 500) return false;
  const L = [...v].filter((c) => /\p{L}/u.test(c)).length, D = [...v].filter((c) => /\d/.test(c)).length;
  if (kind === "name") return L >= 2 && D < 4;
  if (kind === "number") { const w = v.replace(/[ ,]/g, ""); return /^\d{1,6}$/.test(w); }
  if (kind === "email") { const p = v.split("@"); return p.length === 2 && !v.includes(" ") && p[0] && p[1].includes(".") && p[1].split(".").pop().length >= 2; }
  return true;
}

let LGF = [], LGE = null, SIM = null;
const lgData = () => ((ADM && ADM.leadgen) || (V && V.leadgen) || []);
const lgCampuses = () => (ME.role === "agency" && Array.isArray(ME.scope) ? ME.scope : (CFG.territories || []));
const lgFirst = (f) => `Hi GEMS! I'd like admission details for ${short(f.campus)}.`;
const lgLink = (f, src) => `https://wa.me/${WA_NUMBER}?text=${encodeURIComponent(`${lgFirst(f)} (Code ${f.code}${src ? "-" + src : ""})`)}`;
const lgState = (f) => f.on ? ["Live", "ok"] : ["Off", "warn"];
function qrCanvas(text, px = 8) {
  const q = qrcode(0, "M"); q.addData(text); q.make();
  const n = q.getModuleCount(), m = 4, c = document.createElement("canvas"); c.width = c.height = (n + m * 2) * px;
  const g = c.getContext("2d"); g.fillStyle = "#fff"; g.fillRect(0, 0, c.width, c.height); g.fillStyle = "#041E42";
  for (let r = 0; r < n; r++) for (let k = 0; k < n; k++) if (q.isDark(r, k)) g.fillRect((k + m) * px, (r + m) * px, px, px);
  return c;
}
const fmt7 = () => new Date(Date.now() - 6 * 864e5).toISOString().slice(0, 10);
loaders.leadgen = safe(async () => {
  $("#lglist").hidden = false; $("#lgedit").hidden = true; $("#lgview").hidden = true;
  LGF = lgData();
  const all = LGF.flatMap((f) => f.leads), d7 = fmt7();
  $("#lgkpi").innerHTML = [[LGF.filter((f) => f.on).length + " / " + LGF.length, "Chat journeys live", "g"], [LGF.reduce((a, f) => a + (f.chats || 0), 0), "Chats started", "c"], [all.filter((l) => l.at >= d7).length, "Leads in 7 days", "w"], [all.filter((l) => l.human).length, "Asked to talk now", ""]]
    .map(([b, l, c]) => `<div class="kpi ${c}"><b>${esc(b)}</b><span>${esc(l)}</span></div>`).join("");
  $("#lgcards").innerHTML = LGF.map((f, i) => { const [st, sc] = lgState(f);
    return `<div class="lgcard" data-i="${i}"><div class="lgtop"><b>${esc(f.title)}</b><span class="pill ${sc}">${st}</span></div>
      <div class="tags"><span class="pill">${esc(short(f.campus))}</span><span class="pill c">Code ${esc(f.code)}</span><span class="pill">${f.steps.length} steps</span>${f.sheet_set ? '<span class="pill ok">Sheet connected</span>' : ""}</div>
      <div class="lgmini">${f.steps.slice(0, 14).map((s) => `<i style="background:${LGS[s.type][1]}" title="${esc(LGS[s.type][0])}"></i>`).join("")}</div>
      <div class="tstats"><div><b>${n0(f.chats)}</b><span>Chats</span></div><div><b>${n0(f.n)}</b><span>Leads</span></div><div><b>${f.chats ? Math.round(100 * f.n / f.chats) + "%" : "–"}</b><span>Chat → lead</span></div></div>
      <div class="tfoot"><span>${esc(f.by_name || "")} · ${ago(f.modified)}</span><span class="link">Open →</span></div></div>`; }).join("") ||
    `<div class="card pad empty" style="grid-column:1/-1"><img src="logo.png" alt=""><b>No chat journeys yet</b><span>Start with + New chat journey. A ready-made admissions chat is filled in for you to change.</span></div>`;
});
$("#lgcards").addEventListener("click", (e) => { const c = e.target.closest("[data-i]"); if (c) lgOpen(LGF[c.dataset.i]); });
$("#lgnew").addEventListener("click", () => { const c = lgCampuses()[0] || ""; lgEdit({ title: "Admissions chat", campus: c, steps: lgPreset(short(c)), sources: LG_SOURCES.slice() }); });

const lgNewId = () => { let i = LGE.steps.length + 1; while (LGE.steps.some((s) => s.id === "s" + i)) i++; return "s" + i; };
const lgLabel = (s, i) => `${i + 1} · ${LGS[s.type][0]}: ${(s.text || "").replace(/\s+/g, " ").slice(0, 34)}`;
function lgGoSel(val, k, self) {
  return `<select data-k="${k}"><option value="">End the chat</option>${LGE.steps.map((s, i) => s.id === self ? "" : `<option value="${s.id}" ${s.id === val ? "selected" : ""}>Go to ${esc(lgLabel(s, i))}</option>`).join("")}</select>`;
}
function lgEdit(f) {
  LGE = JSON.parse(JSON.stringify(f)); LGE.steps = LGE.steps || [];
  $("#lglist").hidden = true; $("#lgview").hidden = true; const box = $("#lgedit"); box.hidden = false;
  box.innerHTML = `<div class="head"><div><button class="link" id="lgback">← All chat journeys</button><h2>${f.id ? "Edit chat journey" : "New chat journey"}</h2><p class="sub">Build the chat step by step. Try it on the phone at the right as a parent would.</p></div>
    <div class="sp">${f.id ? '<button class="btn" id="lgdup">Duplicate</button>' : ""}<button class="btn dark" id="lgsave">Save</button></div></div>
    <div class="lgbld"><div>
      <div class="card pad form"><div class="row"><div><label>Journey name (for you)</label><input id="lgt" value="${esc(LGE.title)}" maxlength="60"></div>
        <div><label>Campus</label><select id="lgc">${lgCampuses().map((t) => `<option value="${esc(t)}" ${t === LGE.campus ? "selected" : ""}>${esc(short(t))}</option>`).join("")}</select></div>
        <div><label>Code (starts the chat)</label><input id="lgcode" value="${esc(LGE.code || "")}" placeholder="e.g. KAL1" maxlength="8" ${f.id ? "disabled" : ""}></div></div>
        <label style="margin-top:12px">Where you'll share it <span class="muted">(one link and QR code each, so every lead shows where it came from)</span></label>
        <div class="chips" id="lgsrc">${[...new Set([...LG_SOURCES, ...(LGE.sources || [])])].map((s) => `<label><input type="checkbox" value="${s}" ${(LGE.sources || []).includes(s) ? "checked" : ""}>${esc(LG_SRCN[s] || s)}</label>`).join("")}</div></div>
      <div class="lgflow" id="lgsteps"></div>
      <div class="lgadd">${Object.entries(LGS).map(([k, [l, c, h]]) => `<button class="btn sm" type="button" data-addt="${k}" title="${esc(h)}"><span class="dot" style="background:${c}"></span>+ ${esc(l)}</button>`).join("")}</div>
    </div>
    <div class="lgprev"><div class="ph2" style="padding:0 0 8px"><span class="small muted">Test chat: tap the buttons or type</span><button class="btn sm" id="simgo">↻ Restart</button></div><div id="lgp"></div></div></div>`;
  const read = () => { LGE.title = $("#lgt").value; LGE.campus = $("#lgc").value; LGE.code = $("#lgcode").value.toUpperCase(); LGE.sources = $$("#lgsrc input:checked").map((x) => x.value); };
  const draw = () => {
    $("#lgsteps").innerHTML = LGE.steps.map((s, i) => { const [l, c, h] = LGS[s.type];
      const ins = LGE.steps.filter((x) => x.save).map((x) => `<button type="button" class="ins" data-ins="{${esc(x.save)}}">{${esc(x.save)}}</button>`).join("");
      return `<div class="lgstep form" data-s="${i}" style="--c:${c}"><div class="lghd"><span class="num">${i + 1}</span><b>${esc(l)}</b><span class="small muted">${esc(h)}</span>
        <span class="sp"><button class="btn sm" type="button" data-mv="-1" title="Move up">↑</button><button class="btn sm" type="button" data-mv="1" title="Move down">↓</button><button class="btn sm red" type="button" data-del title="Remove">✕</button></span></div>
        <textarea data-k="text" rows="2" maxlength="1000" placeholder="${s.type === "lead" ? "Optional: message after the lead is saved" : "What the parent reads"}">${esc(s.text || "")}</textarea>
        ${ins ? `<div class="small muted insrow">Insert an answer: ${ins}</div>` : ""}
        ${s.type === "ask" ? `<div class="row"><div><label>Save answer as (sheet column)</label><input data-k="save" value="${esc(s.save || "")}" maxlength="30" placeholder="e.g. Parent name"></div><div><label>Expect</label><select data-k="kind">${Object.entries(LGK).map(([k, v]) => `<option value="${k}" ${s.kind === k ? "selected" : ""}>${v}</option>`).join("")}</select></div></div>
          <label>If the reply doesn't fit</label><input data-k="retry" value="${esc(s.retry || "")}" maxlength="200" placeholder="${esc(LG_RETRY[s.kind || "text"])}">` : ""}
        ${s.type === "pick" ? `<label>Save choice as (sheet column)</label><input data-k="save" value="${esc(s.save || "")}" maxlength="30" placeholder="e.g. Grade">
          <label>Choices <span class="muted">(${s.opts.length <= 3 ? "shown as buttons" : "shown as a list"}; 20 letters each)</span></label>
          ${s.opts.map((o, k) => `<div class="optrow" data-o="${k}"><input data-ok="t" value="${esc(o.t)}" maxlength="20" placeholder="Choice ${k + 1}">${lgGoSel(o.go, "go", s.id).replace('data-k="go"', 'data-ok="go"').replace("End the chat", "Then: the step below")}<button class="btn sm" type="button" data-odel>✕</button></div>`).join("")}
          ${s.opts.length < 10 ? '<button class="btn sm" type="button" data-oadd>+ Choice</button>' : ""}` : ""}
        ${["say", "ask", "lead", "pick"].includes(s.type) ? `<div class="lgnext"><span class="small muted">${s.type === "pick" ? "Choices with no step of their own" : "Then"}</span>${lgGoSel(s.next, "next", s.id)}</div>` : ""}</div>`; }).join("") || '<div class="card pad muted">No steps yet: add one below.</div>';
    sim(true);
  };
  const sim = (reset) => {
    if (reset || !SIM) { SIM = { sess: { ans: {}, path: [], at: "" }, log: [{ me: 1, text: `${lgFirst(LGE)} (Code ${LGE.code || "…"})` }] }; lgStep(LGE, SIM.sess, null)[0].forEach((o) => SIM.log.push(o)); }
    const last = SIM.log.length - 1;
    $("#lgp").innerHTML = `<div class="ph"><div class="phbar"><img src="logo.png" alt=""><div><b>GEMS Education</b><span>WhatsApp Business</span></div></div>
      <div class="phchat" id="simlog">${SIM.log.map((m, i) => `<div class="bubble ${m.me ? "me" : ""}">${esc(m.text)}${m.opts ? (m.opts.length <= 3 ? `<div class="btns">${m.opts.map((o) => `<button ${i === last ? "" : "disabled"} data-sb="${esc(o.id)}">${esc(o.title)}</button>`).join("")}</div>` : `<div class="btns"><button ${i === last ? "" : "disabled"} data-list="${i}">☰ Select Option</button></div>${SIM.open === i ? `<div class="wlist">${m.opts.map((o) => `<button data-sb="${esc(o.id)}">${esc(o.title)}</button>`).join("")}</div>` : ""}`) : ""}</div>`).join("")}
      ${SIM.sess.done ? `<div class="sysmsg">${SIM.sess.human ? "Chat handed to the counsellor" : "Chat ended"}${SIM.sess.lead || SIM.sess.human ? " · lead saved" : ""}</div>` : ""}
      ${Object.keys(SIM.sess.ans).length ? `<div class="sysmsg left">Sheet row so far: ${Object.entries(SIM.sess.ans).map(([k, v]) => `<b>${esc(k)}</b> ${esc(v)}`).join(" · ")}</div>` : ""}</div>
      <form class="phin" id="simf"><input id="simt" placeholder="Type a reply…" autocomplete="off"><button>➤</button></form></div>`;
    const lg = $("#simlog"); lg.scrollTop = lg.scrollHeight;
  };
  const reply = (text, id) => { if (SIM.sess.done) return; SIM.open = null; SIM.log.push({ me: 1, text }); lgStep(LGE, SIM.sess, { text, id })[0].forEach((o) => SIM.log.push(o)); sim(false); };
  $("#lgp").addEventListener("click", (e) => { const b = e.target.closest("[data-sb]"); if (b) return reply(b.textContent, b.dataset.sb);
    const l = e.target.closest("[data-list]"); if (l) { SIM.open = SIM.open === +l.dataset.list ? null : +l.dataset.list; sim(false); } });
  $("#lgp").addEventListener("submit", (e) => { e.preventDefault(); const v = $("#simt").value.trim(); if (v) reply(v, ""); });
  $("#simgo").onclick = () => sim(true);
  $("#lgsteps").addEventListener("input", (e) => { const r = e.target.closest("[data-s]"); if (!r) return; const s = LGE.steps[r.dataset.s];
    const o = e.target.closest("[data-o]");
    if (o && e.target.dataset.ok) { s.opts[o.dataset.o][e.target.dataset.ok] = e.target.value; if (e.target.dataset.ok === "go") return sim(true); return sim(true); }
    const k = e.target.dataset.k; if (!k) return; s[k] = e.target.value;
    if (k === "kind" || k === "next") draw(); else if (k === "save") { sim(true); } else sim(true); });
  $("#lgsteps").addEventListener("change", (e) => { if (e.target.dataset.k === "save") draw(); });
  $("#lgsteps").addEventListener("click", (e) => { const r = e.target.closest("[data-s]"); if (!r) return; const i = +r.dataset.s, s = LGE.steps[i];
    const ins = e.target.closest("[data-ins]"); if (ins) { const ta = $("textarea", r); const p = ta.selectionStart ?? ta.value.length; ta.value = ta.value.slice(0, p) + ins.dataset.ins + ta.value.slice(p); s.text = ta.value; ta.focus(); return sim(true); }
    if (e.target.closest("[data-del]")) { const id = s.id; LGE.steps.splice(i, 1); LGE.steps.forEach((x) => { if (x.next === id) x.next = ""; (x.opts || []).forEach((o) => { if (o.go === id) o.go = ""; }); }); return draw(); }
    const mv = e.target.closest("[data-mv]"); if (mv) { const j = i + +mv.dataset.mv; if (j >= 0 && j < LGE.steps.length) { [LGE.steps[i], LGE.steps[j]] = [LGE.steps[j], LGE.steps[i]]; draw(); } return; }
    if (e.target.closest("[data-oadd]")) { s.opts.push({ t: "", go: "" }); return draw(); }
    const od = e.target.closest("[data-odel]"); if (od) { s.opts.splice(+od.closest("[data-o]").dataset.o, 1); return draw(); } });
  $(".lgadd").onclick = (e) => { const b = e.target.closest("[data-addt]"); if (!b) return; const t = b.dataset.addt, id = lgNewId();
    const prev = LGE.steps[LGE.steps.length - 1]; if (prev && !prev.next && ["say", "ask", "lead"].includes(prev.type)) prev.next = id;
    LGE.steps.push({ id, type: t, text: { say: "", ask: "", pick: "", lead: "Thank you! Our admissions counsellor will call you shortly.", human: "Connecting you to our admissions team. They will reply here shortly.", end: "Thank you for choosing GEMS! 😊" }[t],
      next: "", ...(t === "ask" ? { save: "", kind: "text", retry: "" } : t === "pick" ? { save: "", opts: [{ t: "", go: "" }, { t: "", go: "" }] } : {}) });
    draw(); const all = $$(".lgstep"); all[all.length - 1].scrollIntoView({ behavior: "smooth", block: "center" }); $("textarea", all[all.length - 1]).focus(); };
  ["#lgt", "#lgc", "#lgcode"].forEach((s) => $(s).addEventListener("input", () => { read(); sim(true); }));
  $("#lgback").onclick = () => loaders.leadgen();
  if ($("#lgdup")) $("#lgdup").onclick = () => lgEdit({ ...LGE, id: "", code: "", on: 0, title: LGE.title + " (copy)" });
  $("#lgsave").onclick = safe(async () => { read();
    if (!LGE.campus) throw new Error("Pick a campus");
    LGE.steps.forEach((s, i) => { const n = "Step " + (i + 1) + ": ";
      if (!String(s.text || "").trim() && s.type !== "lead") throw new Error(n + "write the message");
      if ((s.type === "ask" || s.type === "pick") && !String(s.save || "").trim()) throw new Error(n + "name the sheet column for the answer");
      if (s.type === "pick") { s.opts = s.opts.filter((o) => o.t.trim()); if (s.opts.length < 2) throw new Error(n + "give at least 2 choices"); } });
    if (!LGE.steps.length) throw new Error("Add at least one step");
    const id = String(await send("lg_save", { flow: LGE })).trim(); toast("Saved"); await loadData(); LGF = lgData(); lgOpen(LGF.find((x) => x.id === id) || LGF[0]); });
  draw();
}
function lgOpen(f) {
  if (!f) return loaders.leadgen();
  $("#lglist").hidden = true; $("#lgedit").hidden = true; const box = $("#lgview"); box.hidden = false;
  const [st, sc] = lgState(f), adm = ME.role === "admin", srcs = [""].concat(f.sources || []);
  const cols = [...new Set(f.leads.flatMap((l) => Object.keys(l.answers)))];
  const top = Math.max(1, f.chats || 0);
  box.innerHTML = `<div class="head"><div><button class="link" id="lgback2">← All chat journeys</button><h2>${esc(f.title)} <span class="pill ${sc}" style="vertical-align:middle">${st}</span></h2><p class="sub">${esc(short(f.campus))} · code ${esc(f.code)} · ${n0(f.chats)} chats · ${n0(f.n)} leads</p></div>
    <div class="sp"><button class="btn" id="lged">Edit</button>${adm ? `<button class="btn ${f.on ? "red" : "dark"}" id="lgon">${f.on ? "Switch off" : "Switch on"}</button>` : ""}<button class="btn red" id="lgdel">Delete</button></div></div>
    ${f.error ? `<div class="banner">WhatsApp said: ${esc(f.error)}</div>` : ""}
    <div class="steps"><div class="done"><b>1</b>Build & test<span>Saved. Try it again any time in Edit.</span></div><div class="${f.on ? "done" : "cur"}"><b>2</b>Switch on<span>${adm ? "You switch it on." : "An admin switches it on."} Then parents who send the code get the chat.</span></div><div class="${f.sheet_set ? "done" : ""}"><b>3</b>Google Sheet<span>Every lead is copied there.</span></div><div class="${f.chats ? "done" : ""}"><b>4</b>Share links & QR<span>Ads, website, posters.</span></div></div>
    <div class="card"><h3 class="th">Where parents drop off</h3><div class="funnel">${f.steps.map((s, i) => { const n = (f.reach || {})[s.id] || 0; return `<div class="frow"><span class="small">${esc(lgLabel(s, i))}</span><div class="fbar"><i style="width:${Math.round(100 * n / top)}%;background:${LGS[s.type][1]}"></i></div><b>${n0(n)}</b></div>`; }).join("")}</div></div>
    <div class="card"><h3 class="th">Links and QR codes</h3><div class="lglinks">${srcs.map((s) => `<div class="lglink"><div class="qr" data-qr="${esc(s)}"></div><div><b>${esc(s ? (LG_SRCN[s] || s) : "General link")}</b><div class="small muted wrapurl">${esc(lgLink(f, s))}</div><div style="display:flex;gap:6px;margin-top:8px"><button class="btn sm" data-copy="${esc(s)}">Copy link</button><button class="btn sm" data-png="${esc(s)}">Download QR</button></div></div></div>`).join("")}</div>
      <p class="small muted pad" style="margin:0">For a click-to-WhatsApp ad, put this in the ad's pre-filled message: <b>${esc(lgFirst(f))} (Code ${esc(f.code)}-ADS)</b></p></div>
    <div class="card pad"><h3>Google Sheet ${f.sheet_set ? '<span class="pill ok">Connected</span>' : ""}</h3>${f.sheet_error ? `<div class="banner">Last copy to the sheet failed: ${esc(f.sheet_error)}</div>` : ""}
      <ol class="small" style="margin:0 0 10px;padding-left:18px;display:grid;gap:4px"><li>Open a new Google Sheet → Extensions → Apps Script.</li><li>Replace everything with the code below (Copy code), then click Save.</li><li>Deploy → New deployment → type Web app → Execute as <b>Me</b>, Who has access <b>Anyone</b> → Deploy → allow access.</li><li>Copy the Web app URL (ends in /exec), paste it here and click Connect. A test row appears in the sheet.</li></ol>
      <div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn sm" id="lgcode">Copy code</button><input id="lgurl" class="search" style="flex:1" placeholder="https://script.google.com/macros/s/…/exec"><button class="btn dark" id="lgsheet">${f.sheet_set ? "Replace and test" : "Connect"}</button>${f.sheet_set ? '<button class="btn" id="lgtest">Send test row</button>' : ""}</div></div>
    <div class="card"><div class="ph2"><h3 class="th" style="margin:0">Leads</h3><button class="btn sm" id="lgcsv" ${f.leads.length ? "" : "disabled"}>Download CSV</button></div><div class="scroll"><table><tr><th>When</th><th>WhatsApp</th><th>Came from</th>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}<th>Talk now</th><th>Sheet</th></tr>${f.leads.map((l) => `<tr><td class="small">${dt(l.at)}</td><td>+91 ${esc(l.phone)}${l.lead ? ` <a class="small" href="https://gemseducation.m.frappe.cloud/crm/leads/${esc(l.lead)}" target="_blank" rel="noopener">CRM ↗</a>` : ""}</td><td class="small">${esc(LG_SRCN[l.source] || l.source || "General")}</td>${cols.map((c) => `<td>${esc(l.answers[c] || "")}</td>`).join("")}<td>${l.human ? '<span class="pill bad">Yes</span>' : ""}</td><td>${l.pushed ? '<span class="pill ok">Copied</span>' : f.sheet_set ? '<span class="pill warn">Waiting</span>' : '<span class="pill">No sheet</span>'}</td></tr>`).join("") || `<tr><td colspan="${5 + cols.length}" class="muted">No leads yet.</td></tr>`}</table></div></div>`;
  $$("[data-qr]", box).forEach((d) => d.appendChild(qrCanvas(lgLink(f, d.dataset.qr), 3)));
  box.onclick = safe(async (e) => {
    const cp = e.target.closest("[data-copy]"), pn = e.target.closest("[data-png]");
    if (cp) { await navigator.clipboard.writeText(lgLink(f, cp.dataset.copy)); toast("Link copied"); }
    if (pn) { const a = document.createElement("a"); a.href = qrCanvas(lgLink(f, pn.dataset.png), 16).toDataURL("image/png"); a.download = `${f.code}${pn.dataset.png ? "-" + pn.dataset.png : ""}-whatsapp-qr.png`; a.click(); }
  });
  $("#lgback2").onclick = () => loaders.leadgen();
  $("#lged").onclick = () => lgEdit(f);
  if ($("#lgon")) $("#lgon").onclick = safe(async () => { const on = !f.on; if (!(await confirmBox(on ? `Switch on "${f.title}"? Any parent who messages the code ${f.code} starts this chat on WhatsApp.` : "Switch off? Parents who send the code get nothing; chats already running stop."))) return; await send("lg_toggle", { id: f.id, on: on ? 1 : 0 }); await loadData(); lgOpen(lgData().find((x) => x.id === f.id)); });
  $("#lgdel").onclick = safe(async () => { if (!(await confirmBox(`Delete "${f.title}"? Its leads stay in your Google Sheet.`))) return; await send("lg_delete", { id: f.id }); await loadData(); loaders.leadgen(); });
  $("#lgcode").onclick = safe(async () => { await navigator.clipboard.writeText(SHEET_CODE); toast("Code copied: paste it in Apps Script"); });
  $("#lgsheet").onclick = safe(async () => { const u = $("#lgurl").value.trim(); if (!u) throw new Error("Paste the Web app URL first"); await send("lg_sheet", { id: f.id, url: u }); toast("Connected: check the sheet for a test row"); await loadData(); lgOpen(lgData().find((x) => x.id === f.id)); });
  if ($("#lgtest")) $("#lgtest").onclick = safe(async () => { await send("lg_sheet", { id: f.id }); toast("Test row sent"); });
  $("#lgcsv").onclick = () => { const head = ["When", "WhatsApp", "Came from", ...cols, "Talk now"]; const q = (x) => `"${String(x ?? "").replace(/"/g, '""')}"`;
    const csv = [head, ...f.leads.map((l) => [l.at, "+91" + l.phone, l.source || "General", ...cols.map((c) => l.answers[c] || ""), l.human ? "Yes" : ""])].map((r) => r.map(q).join(",")).join("\n");
    const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" })); a.download = `${f.code}-leads.csv`; a.click(); };
}
const SHEET_CODE = `// GEMS WhatsApp chat journeys -> this sheet. Paste in Extensions > Apps Script, then Deploy > New deployment > Web app (Execute as: Me, Who has access: Anyone).
function doPost(e) {
  var d = JSON.parse(e.postData.contents), a = d.answers || {};
  var sh = SpreadsheetApp.getActiveSpreadsheet().getSheets()[0];
  var base = { "Time": d.time, "Form": d.flow, "Campus": d.campus, "WhatsApp": d.phone, "Came from": d.source };
  if (sh.getLastRow() === 0) sh.appendRow(Object.keys(base));
  var head = sh.getRange(1, 1, 1, sh.getLastColumn()).getValues()[0];
  Object.keys(a).forEach(function (k) { if (head.indexOf(k) < 0) { head.push(k); sh.getRange(1, head.length).setValue(k); } });
  sh.appendRow(head.map(function (h) { return h in base ? base[h] : (a[h] || ""); }));
  return ContentService.createTextOutput('{"ok":true}').setMimeType(ContentService.MimeType.JSON);
}`;

// ---------------- dialogs ----------------
// ---------------- usage log: sign-ins, activity, tabs and changes, with IP and rough place (admins read it) ----------------
const USAGE = (() => {
  const Q = "gems-wa-usage", IPK = "gems-hub-ip", LOCK = "gems-hub-iploc", BEAT = 5 * 60e3, IPRE = /^[0-9a-f.:]{3,45}$/i;   // IP cache shared with the Reports Hub
  const ls = { get: (k) => { try { return localStorage.getItem(k); } catch (e) { return null; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch (e) {} } };
  const read = () => { try { return JSON.parse(ls.get(Q)) || []; } catch (e) { return []; } };
  const write = (q) => ls.set(Q, JSON.stringify(q.slice(-300)));
  const ipNow = () => { try { const c = JSON.parse(ls.get(IPK)); return c && Date.now() - c.t < 10 * 60e3 ? c.ip : null; } catch (e) { return null; } };
  const locs = () => { try { return JSON.parse(ls.get(LOCK)) || {}; } catch (e) { return {}; } };
  const locOf = (ip) => (ip && locs()[ip]) || null;
  let ipP = null;
  const getIp = () => ipNow() ? Promise.resolve(ipNow()) : ipP || (ipP = (async () => {
    for (const u of ["https://api64.ipify.org?format=json", "https://api.ipify.org?format=json"]) {
      try { const r = await fetch(u, { cache: "no-store" }); const ip = r.ok && String((await r.json()).ip || "").trim(); if (ip && IPRE.test(ip)) { ls.set(IPK, JSON.stringify({ ip, t: Date.now() })); return ip; } } catch (e) {}
    }
    return null;
  })().finally(() => { ipP = null; }));
  const getLoc = async (ip) => {
    if (!ip || locOf(ip)) return locOf(ip);
    try {
      const j = await (await fetch(`https://ipapi.co/${encodeURIComponent(ip)}/json/`)).json();
      if (j && !j.error) { const loc = [j.city, j.region, j.country_code].filter(Boolean).join(", ") + (j.org ? " · " + j.org : ""); const m = locs(); m[ip] = loc.slice(0, 80); ls.set(LOCK, JSON.stringify(m)); return loc; }
    } catch (e) {}
    return null;
  };
  function log(e, r) {
    if (!UID) return;
    const q = read(), ip = ipNow();
    q.push(Object.assign({ at: new Date().toISOString(), u: UID, e }, r ? { r: String(r).slice(0, 120) } : {}, ip ? { ip, loc: locOf(ip) || "" } : {}));
    write(q);
  }
  function beat() {
    if (!UID || document.hidden) return;
    const now = Date.now(), q = read(), last = q.filter((x) => x.u === UID && x.e === "active").pop();
    if (last && now - Date.parse(last.to) < 2 * BEAT) last.to = new Date(now).toISOString();
    else q.push({ at: new Date(now - BEAT).toISOString(), to: new Date(now).toISOString(), u: UID, e: "active", ip: ipNow() || "", loc: locOf(ipNow()) || "" });
    write(q);
  }
  async function flush(leaving) {
    if (!UID || !ACCESS) return;   // kept on this device until changes are set up
    const q = read(), mine = q.filter((x) => x.u === UID);
    if (!mine.length) return;
    if (!leaving) await getLoc(await getIp());
    const ip = ipNow();
    const ev = mine.map((x) => Object.assign({}, x, x.ip ? {} : { ip: ip || "" }, x.loc ? {} : { loc: locOf(x.ip || ip) || "" }));
    try { if (await send("usage", { ev }, null, true)) write(q.filter((x) => x.u !== UID || !mine.includes(x))); } catch (e) {}
  }
  let timer = null;
  function start() {
    getIp().then(getLoc);
    log("signin");
    clearInterval(timer);
    timer = setInterval(() => { beat(); if (read().some((x) => x.u === UID && Date.now() - Date.parse(x.at) > 10 * 60e3)) flush(); }, BEAT);
    setTimeout(flush, 15000);
  }
  document.addEventListener("visibilitychange", () => { if (document.hidden) flush(true); else if (UID) log("visit"); });
  return { log, start, flush, ipNow, locOf };
})();

const EV = { signin: "Signed in", signout: "Signed out", visit: "Came back to the page", tab: "Opened", active: "Active", action: "Changed" };
const TABN = { dash: "Dashboard", inbox: "Inbox", leadgen: "Lead gen", blasts: "WhatsApp blast", journeys: "Journeys", templates: "Templates", settings: "Settings", usage: "Usage" };
loaders.usage = safe(async () => {
  if (ME.role !== "admin") return;
  await loadData();
  const all = (ADM && ADM.usage) || [];
  const roleOf = Object.fromEntries(((ADM && ADM.access) || []).map((a) => [a.login, a.role === "campus" ? a.campuses.map(short).join(", ") : a.role === "admin" ? "Admin" : a.role === "counsellor" ? "Counsellor " + (a.who || "") : a.role === "agency" ? "Agency " + (a.campuses || []).map(short).join(", ") : "All campuses"]));
  const who = (x) => x.name || roleOf[x.u] || "login " + x.u.slice(0, 6);
  const people = [...new Map(all.map((x) => [x.u, who(x)])).entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const sel = $("#uwho"), cur = sel.value;
  sel.innerHTML = '<option value="">Everyone</option>' + people.map(([u, n]) => `<option value="${esc(u)}" ${u === cur ? "selected" : ""}>${esc(n)}</option>`).join("");
  const days = segVal("#udays", "d") || "7";
  const since = new Date(Date.now() - (+days) * 864e5);
  if (days === "1") since.setHours(0, 0, 0, 0);
  const kind = segVal("#ukind", "k");
  const rows = all.filter((x) => new Date(x.at) >= since && (!sel.value || x.u === sel.value) && (!kind || x.e === kind));
  const sum = {};
  for (const x of all.filter((x) => new Date(x.at) >= since && (!sel.value || x.u === sel.value))) {
    const s = sum[x.u] || (sum[x.u] = { name: who(x), signin: 0, action: 0, mins: 0, last: "", ips: new Set() });
    if (x.e === "signin") s.signin++; if (x.e === "action") s.action++;
    if (x.e === "active" && x.to) s.mins += Math.max(0, (new Date(x.to) - new Date(x.at)) / 60000);
    const end = x.to || x.at; if (end > s.last) s.last = end; if (x.ip) s.ips.add(x.ip);
  }
  const S = Object.values(sum);
  $("#ukpi").innerHTML = [[S.length, "People active", "c"], [S.reduce((a, s) => a + s.signin, 0), "Sign-ins", ""], [(() => { const m = Math.round(S.reduce((a, s) => a + s.mins, 0)); return m < 60 ? m + " min" : Math.floor(m / 60) + " h " + (m % 60) + " min"; })(), "Active time", "g"], [S.reduce((a, s) => a + s.action, 0), "Changes made", "w"]].map(([b, l, c]) => `<div class="kpi ${c}"><b>${esc(b)}</b><span>${esc(l)}</span></div>`).join("");
  $("#usum").innerHTML = "<tr><th>Person</th><th class=num>Sign-ins</th><th class=num>Active (min)</th><th class=num>Changes</th><th>Last seen</th><th>IPs</th></tr>" +
    Object.values(sum).sort((a, b) => b.last.localeCompare(a.last)).map((s) => `<tr><td><div class="who-cell"><span class="av">${esc(initials(s.name))}</span><b>${esc(s.name)}</b></div></td><td class=num>${s.signin}</td><td class=num>${Math.round(s.mins)}</td><td class=num>${s.action}</td><td class="small">${esc(new Date(s.last).toLocaleString("en-IN", { timeZone: "Asia/Kolkata", day: "numeric", month: "short", hour: "numeric", minute: "2-digit" }))}</td><td class="small muted">${esc([...s.ips].slice(0, 3).join(", "))}</td></tr>`).join("") || '<tr><td class="muted">No activity in this period yet.</td></tr>';
  $("#ulog").innerHTML = "<tr><th>When (IST)</th><th>Person</th><th>What</th><th>IP</th><th>Place</th></tr>" + rows.slice(0, 1000).map((x) => {
    const when = new Date(x.at).toLocaleString("en-IN", { timeZone: "Asia/Kolkata", day: "numeric", month: "short", hour: "numeric", minute: "2-digit" }) + (x.to ? " – " + new Date(x.to).toLocaleTimeString("en-IN", { timeZone: "Asia/Kolkata", hour: "numeric", minute: "2-digit" }) : "");
    const what = (EV[x.e] || x.e) + (x.e === "tab" ? " " + (TABN[x.r] || x.r) : x.r ? ": " + x.r : "");
    return `<tr><td class="small">${esc(when)}</td><td>${esc(who(x))}</td><td class="small">${esc(what)}</td><td class="small muted">${esc(x.ip || "")}</td><td class="small muted">${esc(x.loc || "")}</td></tr>`;
  }).join("");
});
$("#uwho").addEventListener("change", () => loaders.usage()); seg("#udays", () => loaders.usage()); seg("#ukind", () => loaders.usage());

function confirmBox(text) { return new Promise((res) => { $("#mbox").innerHTML = `<p style="margin:0">${esc(text)}</p><div style="display:flex;gap:8px;justify-content:flex-end"><button class="btn" data-r="0">Cancel</button><button class="btn dark" data-r="1">Yes, go ahead</button></div>`; $("#modal").hidden = false; $("#mbox").onclick = (e) => { const b = e.target.closest("[data-r]"); if (b) { $("#modal").hidden = true; res(b.dataset.r === "1"); } }; }); }
function promptBox(text, ph) { return new Promise((res) => { $("#mbox").innerHTML = `<p style="margin:0">${esc(text)}</p><input id="pin" placeholder="${esc(ph)}" style="border:1px solid #D2D2D7;border-radius:9px;padding:9px 11px;font-size:16px"><div style="display:flex;gap:8px;justify-content:flex-end"><button class="btn" data-r="0">Cancel</button><button class="btn dark" data-r="1">Send</button></div>`; $("#modal").hidden = false; $("#pin").focus(); $("#mbox").onclick = (e) => { const b = e.target.closest("[data-r]"); if (b) { $("#modal").hidden = true; res(b.dataset.r === "1" ? $("#pin").value.trim() : ""); } }; }); }

(async () => {   // still signed in (here or on the Reports Hub)? Show a splash, never the sign-in form, while checking
  const ss = store.get();
  if (ss && ss.u && ss.k) {
    for (let i = 0; i < 2; i++) {
      try {
        const L = await (await fetch(LOGINS + "?t=" + Date.now(), { cache: "no-store" })).json();
        if (!L[ss.u]) break;
        await unlock(ss.u, L[ss.u], b64(ss.k)); await loadData(); await start(NAME || "Signed in"); return;
      } catch (e) {
        if (/no access/.test(e.message)) { $("#err").textContent = e.message; break; }
        if (/OperationError|decrypt/i.test(e.name + e.message)) break;   // password changed since: sign in again
        if (i) $("#err").textContent = e.message;
        await new Promise((r) => setTimeout(r, 1500));
      }
    }
  }
  let as = null; try { as = JSON.parse(localStorage.getItem(AUDIT_SESSION)); } catch (x) {}
  if (as && as.u && as.k) {
    try { const A = await (await fetch(AUDIT_LOGINS + "?t=" + Date.now(), { cache: "no-store" })).json();
      if (isAgency(A[as.u])) { await unlockAgency(as.u, A[as.u], b64(as.k)); await loadData(); await start(NAME || "Signed in"); return; } } catch (e) {}
  }
  $("#splash").hidden = true; $("#gate").hidden = false; $("#user").focus();
})();
})();
