// jsift: one page. Paste a link, read what the scan found, open a row to
// see it in its code.
//
// No markup is ever built from a string: every node is made with h() and
// takes its text through textContent, so a value a scan found can only be
// read by the browser as text.
"use strict";

const TOKEN = new URLSearchParams(location.search).get("t") || "";
const SEVS = ["critical", "high", "medium", "low", "info"];
const GROUP_CAP = 60;

const store = {
  get(k, d) { try { const v = localStorage.getItem("jsift." + k); return v == null ? d : JSON.parse(v); } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem("jsift." + k, JSON.stringify(v)); } catch (e) { /* private mode */ } },
};

const S = {
  running: false, ctrl: null, now: "", files: 0, target: "",
  findings: [], audits: [], summary: null, error: "",
  tab: "findings", q: "", open: {}, all: {},
  hide: store.get("hide", false),
  history: [], meta: {},
};

// ── nodes ──
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  if (typeof attrs === "string") e.className = attrs;
  else for (const k in attrs || {}) {
    const v = attrs[k];
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "value" || k === "checked" || k === "disabled") e[k] = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
}
const $ = id => document.getElementById(id);
const nf = n => (n || 0).toLocaleString("en-US");
const plural = (n, one, many) => nf(n) + " " + (n === 1 ? one : (many || one + "s"));
function bytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB"]; let i = 0;
  while (n >= 1024 && i < 3) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : n) + " " + u[i];
}
function ago(iso) {
  const d = (Date.now() - new Date(iso).getTime()) / 1000;
  if (d < 60) return "just now";
  if (d < 3600) return Math.floor(d / 60) + " min ago";
  if (d < 86400) return Math.floor(d / 3600) + " h ago";
  return Math.floor(d / 86400) + " d ago";
}
function toast(text) {
  const t = h("div", { class: "toast", role: "status" }, text);
  document.body.append(t);
  setTimeout(() => t.remove(), 2200);
}
function copy(text, what) {
  if (!navigator.clipboard) return toast("This browser does not allow copying here");
  navigator.clipboard.writeText(text).then(() => toast((what || "Value") + " copied"), () => toast("The browser refused to copy"));
}

// ── what a value looks like on screen ──
// Values are shown whole, as the command line shows them. "Hide values"
// keeps four characters at each end, and nothing of a short value.
function mask(v) {
  v = String(v || "");
  if (v.length <= 12) return "•".repeat(Math.max(v.length, 4));
  return v.slice(0, 4) + "•".repeat(Math.min(v.length - 8, 16)) + v.slice(-4);
}
const hides = f => S.hide && f.kind !== "intel";
const shown = f => hides(f) ? mask(f.secret) : (f.secret || "");
function fileOf(src) {
  if (!src) return "";
  try {
    const u = new URL(src);
    if (u.hash && /^#inline/.test(u.hash)) return (u.pathname.split("/").pop() || u.host) + " " + u.hash.slice(1).replace("-", " ");
    return u.pathname.split("/").filter(Boolean).pop() || u.host;
  } catch (e) { return src.split("/").pop(); }
}
const where = f => fileOf(f.location.source) + (f.location.line ? ":" + f.location.line : "");
function endpointText(f) {
  const m = ((f.extra || {}).method || "").toUpperCase();
  return (m ? m + " " : "") + (f.secret || "");
}

// ── the parts of a scan ──
const isDropped = f => !!f.dropped;
const secrets = () => S.findings.filter(f => !isDropped(f) && f.kind === "secret");
const review = () => S.findings.filter(f => !isDropped(f) && (f.kind === "review" || f.kind === "suspicious"));
const publicKeys = () => S.findings.filter(f => !isDropped(f) && f.kind === "public-by-design");
const recon = () => S.findings.filter(f => !isDropped(f) && f.kind === "intel");
const dropped = () => S.findings.filter(isDropped);
const checks = () => S.audits.flatMap(a => (a.checks || []).map(c => Object.assign({ host: a.host }, c)));
const failing = c => c.state !== "pass" && c.state !== "info";

function matches(f) {
  if (!S.q) return true;
  const q = S.q.toLowerCase();
  return [f.name, f.detector, f.secret, f.location && f.location.source, f.kind, f.severity].some(x => String(x || "").toLowerCase().includes(q));
}

// ── scan ──
async function scan(target) {
  target = target.trim();
  if (!target || S.running) return;
  Object.assign(S, { running: true, now: "Starting", files: 0, target, findings: [], audits: [], summary: null, error: "", open: {}, all: {}, q: "" });
  S.ctrl = new AbortController();
  render();
  try {
    const res = await fetch("/scan", {
      method: "POST", signal: S.ctrl.signal,
      headers: { "Content-Type": "application/json", "X-Jsift-Token": TOKEN },
      body: JSON.stringify({ target, width: "all", audit: $("o-audit").checked, verify: $("o-verify").checked }),
    });
    if (!res.ok) throw new Error((await res.text()).trim() || res.statusText);
    const rd = res.body.getReader(), dec = new TextDecoder();
    let buf = "", last = 0;
    for (;;) {
      const { value, done } = await rd.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (line.trim()) take(JSON.parse(line));
      }
      // redraw at most every 120 ms while lines pour in
      if (Date.now() - last > 120) { last = Date.now(); render(); }
    }
  } catch (e) {
    S.error = e.name === "AbortError" ? "Stopped. What was found before stopping is not shown, because the scan never finished sorting it." : String(e.message || e);
    if (e.name === "AbortError") S.findings = [];
  }
  S.running = false; S.ctrl = null;
  render();
  loadHistory();
}
function take(e) {
  switch (e.kind) {
    case "phase": S.now = { audit: "Reading headers", scan: "Reading sources", verify: "Asking providers", score: "Sorting" }[e.text] || e.text; break;
    case "source": if (e.count) S.files = e.count; S.now = e.text; break;
    case "finding": S.findings.push(e.finding); break;
    case "audit": S.audits.push(e.audit); break;
    case "summary": S.summary = e.summary; break;
    case "error": S.error = e.text; break;
  }
}

// ── render ──
function render() {
  const m = $("main");
  const a = document.activeElement;
  const keep = a && a.id === "q" ? a.selectionStart : null;
  // focus survives a redraw by id, so a row opened from the keyboard keeps it
  const rowId = a && a.dataset ? a.dataset.id : null;
  m.replaceChildren(...(S.running ? running() : S.summary ? results() : idle()).flat(Infinity).filter(Boolean));
  if (rowId) { const r = [...m.querySelectorAll(".row")].find(x => x.dataset.id === rowId); if (r) r.focus(); }
  $("go").textContent = S.running ? "Scanning" : "Scan";
  $("go").disabled = S.running;
  if (keep != null && $("q")) { $("q").focus(); $("q").setSelectionRange(keep, keep); }
}

function idle() {
  const out = [];
  if (S.error) out.push(h("p", "said err", S.error));
  if (!S.history.length) {
    out.push(h("div", "first",
      h("p", null, "Paste a link and press Scan. jsift reads the page, every script it loads and their source maps, and lists the keys, tokens and endpoints it finds in them."),
      h("p", null, "Several links at once work too, separated by spaces or new lines. Scan only what you are allowed to test.")));
    return out;
  }
  out.push(h("h2", null, "Earlier scans", h("span", "n", nf(S.history.length))),
    h("p", "small", "Kept on this machine as counts only, never a value. ",
      h("a", { href: "#", onclick: e => { e.preventDefault(); clearHistory(); } }, "Clear")));
  out.push(h("div", "list hist", S.history.slice(0, 30).map(r => h("button", {
    class: "row", title: "Scan this again",
    onclick: () => { $("target").value = r.target; $("target").focus(); },
  },
  h("span", "val", r.target),
  h("span", "cnt", r.secrets ? plural(r.secrets, "secret") : "no secrets", ", ", plural(r.findings + r.recon, "finding")),
  h("span", "when", ago(r.at))))));
  return out;
}

function running() {
  const n = S.findings.filter(f => !isDropped(f) && f.kind !== "intel").length;
  return [h("div", "run",
    h("p", "said", S.files ? "Read " + plural(S.files, "source") + "." : "Starting.", n ? " " + plural(n, "finding") + " so far." : ""),
    h("span", "now", S.now),
    h("button", { class: "plain", onclick: () => S.ctrl && S.ctrl.abort() }, "Stop"))];
}

function results() {
  const sum = S.summary;
  const sec = secrets(), rev = review(), pub = publicKeys(), rc = recon(), dr = dropped();
  const cs = checks(), bad = cs.filter(failing);
  const live = S.findings.filter(f => f.verification && f.verification.status === "live").length;

  const found = [];
  if (sec.length) found.push(h("b", null, plural(sec.length, "secret")));
  if (rev.length) found.push(plural(rev.length, "value") + " to check");
  if (pub.length) found.push(plural(pub.length, "public key"));
  const eps = rc.filter(f => f.detector === "api-endpoint" || f.detector === "app-route").length;
  if (eps) found.push(plural(eps, "endpoint"));
  if (bad.length) found.push(plural(bad.length, "header issue"));
  const said = h("p", "said",
    "Read " + plural(sum.sources, "source") + " (" + bytes(sum.bytes) + ") in " + sum.took + ". ",
    found.length ? ["Found ", join(found), "."] : "Found no secrets.",
    live ? [" ", h("b", { class: "err" }, plural(live, "key") + " confirmed live"), "."] : "");
  const small = h("p", "small",
    S.target, ". Rules ", (sum.rules || "").slice(0, 12), ", ", sum.engine, ". ",
    h("a", { href: "#", onclick: e => { e.preventDefault(); exportJSON(); } }, "Download JSON"));

  const out = [said, small];
  if (S.error) out.push(h("p", "small err", S.error));
  for (const err of sum.errors || []) out.push(h("p", "small err", err));
  const other = Object.keys(sum.other_sites || {}).sort();
  if (other.length) {
    const n = other.reduce((a, k) => a + sum.other_sites[k], 0);
    out.push(h("p", "small", plural(n, "script") + " from other sites not scanned: " + other.join(", ") + "."));
  }

  const tabs = [
    ["findings", "Findings", sec.length + rev.length + pub.length],
    ["recon", "Endpoints and hosts", rc.length],
    ["headers", "Headers", cs.length ? bad.length : null],
    ["dropped", "Discarded", dr.length],
  ].filter(t => t[2] != null);
  out.push(h("div", { class: "tools", role: "tablist" },
    tabs.map(([id, label, n]) => h("button", {
      class: "tab", role: "tab", "aria-selected": String(S.tab === id),
      onclick: () => { S.tab = id; render(); },
    }, label, h("span", "n", nf(n)))),
    h("span", "grow"),
    h("label", null, h("input", { type: "checkbox", checked: S.hide, onchange: e => { S.hide = e.target.checked; store.set("hide", S.hide); render(); } }), "Hide values"),
    h("input", { id: "q", type: "search", placeholder: "Filter", value: S.q, "aria-label": "Filter the list",
      oninput: e => { S.q = e.target.value; render(); } })));

  if (S.tab === "findings") {
    out.push(group("Secrets", "Values that grant access. Rotate them first.", sec));
    out.push(group("Check these", "They look like credentials, but nothing proves it yet.", rev));
    out.push(group("Public by design", "Meant to be in client code. Nothing to rotate; check what protects the data behind them.", pub));
    if (!sec.length && !rev.length && !pub.length) out.push(h("p", "more", "Nothing that looks like a credential. Endpoints and hosts are in the next tab."));
  } else if (S.tab === "recon") {
    const by = {};
    for (const f of rc) (by[f.name || f.detector] = by[f.name || f.detector] || []).push(f);
    const names = Object.keys(by).sort((a, b) => by[b].length - by[a].length);
    for (const n of names) out.push(group(n, null, by[n]));
    if (!names.length) out.push(h("p", "more", "No endpoints or hosts were named in the code."));
  } else if (S.tab === "headers") {
    out.push(...headers());
  } else {
    out.push(group("Discarded", "Candidates that cannot be live on their face, each with the reason. Listed so nothing is dropped silently.", dr));
    if (!dr.length) out.push(h("p", "more", "Nothing was discarded."));
  }
  if (S.q && !out.flat(Infinity).some(x => x && x.classList && x.classList.contains("list"))) out.push(h("p", "more", "Nothing matches “" + S.q + "”."));
  return out;
}
function join(parts) {
  const out = [];
  parts.forEach((p, i) => { if (i) out.push(i === parts.length - 1 ? " and " : ", "); out.push(p); });
  return out;
}

function group(title, note, list) {
  const rows = list.filter(matches);
  // a group the filter empties says nothing worth a heading
  if (!rows.length) return null;
  const key = S.tab + ":" + title;
  const cap = S.all[key] ? rows.length : GROUP_CAP;
  return [
    h("h2", null, title, h("span", "n", rows.length === list.length ? nf(list.length) : nf(rows.length) + " of " + nf(list.length))),
    note && h("p", "small", note),
    h("div", "list", rows.slice(0, cap).map(f => row(f)),
      rows.length > cap && h("button", { class: "plain more", onclick: () => { S.all[key] = true; render(); } }, "Show the other " + nf(rows.length - cap)),
    ),
  ];
}

function row(f) {
  const id = f.fingerprint + "|" + f.location.source + "|" + f.location.offset;
  const open = !!S.open[id];
  const v = f.verification && f.verification.status;
  const label = f.dropped ? "discarded" : f.kind === "intel" ? (((f.extra || {}).method || "") || "") : f.severity;
  const intel = f.kind === "intel";
  const r = h("button", {
    class: intel ? "row wide" : "row", "aria-expanded": String(open), "data-id": id,
    onclick: () => { S.open[id] = !open; render(); },
  },
  h("span", "sev " + (f.dropped ? "" : f.severity), f.kind === "intel" ? (label || "") : label),
  !intel && h("span", null, f.name || f.detector,
    v === "live" && h("span", "live", "live"),
    v === "revoked" && h("span", "tag", "revoked"),
    f.locally_valid === false && h("span", "tag", "bad checksum")),
  h("span", "val", f.kind === "intel" && (f.extra || {}).method ? f.secret : shown(f)),
  h("span", "loc", h("bdi", null, where(f))));
  r._f = f;
  return open ? [r, detail(f)] : r;
}

function snippet(f) {
  const sn = f.snippet || "", v = f.secret || "";
  const i = v ? sn.indexOf(v) : -1;
  if (i < 0) return sn ? h("div", "code", sn) : null;
  return h("div", "code", sn.slice(0, i), h("mark", null, hides(f) ? mask(v) : v), sn.slice(i + v.length));
}

function detail(f) {
  const loc = f.location || {}, ctx = f.context || {}, ex = f.extra || {}, ver = f.verification;
  const items = [];
  const add = (k, ...v) => { if (v.some(x => x != null && x !== "" && x !== false)) items.push(h("dt", null, k), h("dd", null, v)); };
  add("Value", h("span", "mono", shown(f)));
  add("Where", h("span", "mono", (loc.source || "") + (loc.line ? ":" + loc.line + (loc.column ? ":" + loc.column : "") : "")));
  if (ctx.key || ctx.path) add("Named", h("span", "mono", ctx.path || ctx.key));
  if (ex.method || ex.params) add("Request", h("span", "mono", [ex.method, ex.params && "params " + ex.params].filter(Boolean).join("  ")));
  if (ver) add("Provider", ver.status + (ver.detail ? ": " + ver.detail : "") + (ver.identity ? " (" + ver.identity + ")" : ""));
  add("Discarded", f.dropped);
  add("Why it matters", f.note);
  add("What to do", f.fix);
  add("How sure", f.fp);
  if (f.revoke) add("Revoke", h("span", "mono", f.revoke));
  if (f.docs) add("Docs", h("a", { href: f.docs, target: "_blank", rel: "noreferrer noopener" }, f.docs));
  add("Detector", h("span", "mono", f.detector));

  const id = "raw-" + f.fingerprint;
  return h("div", "open",
    snippet(f),
    h("dl", null, items),
    h("div", "acts",
      h("button", { class: "plain", onclick: () => copy(f.secret, "Value") }, "Copy value"),
      f.revoke && h("button", { class: "plain", onclick: () => copy(f.revoke.replace("<value>", f.secret), "Revoke command") }, "Copy revoke command"),
      h("button", { class: "plain", onclick: e => { const p = $(id); if (p) p.remove(); else e.target.closest(".open").append(h("pre", { class: "raw", id }, JSON.stringify(f, null, 2))); } }, "Raw JSON")));
}

function headers() {
  const out = [];
  for (const a of S.audits) {
    const cs = (a.checks || []).filter(c => !S.q || (c.title + c.evidence).toLowerCase().includes(S.q.toLowerCase()));
    const bad = cs.filter(failing).sort((x, y) => SEVS.indexOf(x.severity) - SEVS.indexOf(y.severity));
    const ok = cs.filter(c => !failing(c));
    out.push(h("h2", null, a.host, h("span", "n", [a.status, a.server].filter(Boolean).join(", "))));
    if (a.error) { out.push(h("p", "small err", a.error)); continue; }
    if (a.cert) out.push(h("p", "small", "Certificate for " + a.cert.subject + ", " + (a.cert.days_left) + " days left" + (a.cert.protocol ? ", " + a.cert.protocol : "") + "."));
    out.push(h("div", "list", bad.map(c => {
      const id = "chk:" + a.host + c.id, open = !!S.open[id];
      const r = h("button", { class: "row", "aria-expanded": String(open), onclick: () => { S.open[id] = !open; render(); } },
        h("span", "sev " + c.severity, c.severity), h("span", null, c.title), h("span", c.evidence ? "val" : "val mute", c.evidence || c.state), h("span", "loc", c.module));
      if (!open) return r;
      const items = [];
      for (const [k, v] of [["Seen", c.evidence], ["Why it matters", c.risk], ["What to do", c.fix]]) if (v) items.push(h("dt", null, k), h("dd", null, v));
      if (c.url) items.push(h("dt", null, "Docs"), h("dd", null, h("a", { href: c.url, target: "_blank", rel: "noreferrer noopener" }, c.url)));
      return [r, h("div", "open", h("dl", null, items))];
    })));
    if (ok.length) out.push(h("p", "more", "Also checked: " + ok.map(c => c.title).join(", ") + "."));
  }
  return out;
}

// ── data ──
function exportJSON() {
  const body = JSON.stringify({ target: S.target, summary: S.summary, findings: S.findings, audits: S.audits }, null, 2);
  const name = "jsift-" + (S.target.replace(/^https?:\/\//, "").replace(/[^A-Za-z0-9.-]+/g, "_").slice(0, 60) || "scan") + ".json";
  const a = h("a", { href: URL.createObjectURL(new Blob([body], { type: "application/json" })), download: name });
  document.body.append(a); a.click(); a.remove();
}
async function loadHistory() {
  try { const r = await fetch("/history", { headers: { "X-Jsift-Token": TOKEN } }); S.history = (await r.json()) || []; } catch (e) { S.history = []; }
  if (!S.running && !S.summary) render();
}
async function clearHistory() {
  try { await fetch("/history", { method: "DELETE", headers: { "X-Jsift-Token": TOKEN } }); } catch (e) { /* shown below */ }
  loadHistory();
}

// ── keys: / filter, j and k move, Enter opens, c copies ──
document.addEventListener("keydown", e => {
  const t = e.target, typing = t.tagName === "INPUT" && t.type !== "checkbox";
  if (e.key === "Escape" && typing) { t.blur(); return; }
  if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === "/") { e.preventDefault(); ($("q") || $("target")).focus(); return; }
  const rows = [...document.querySelectorAll("main .row")];
  if (!rows.length) return;
  const i = rows.indexOf(t.closest && t.closest(".row"));
  if (e.key === "j" || e.key === "k") {
    e.preventDefault();
    const n = rows[Math.max(0, Math.min(rows.length - 1, i < 0 ? 0 : i + (e.key === "j" ? 1 : -1)))];
    n.focus(); n.scrollIntoView({ block: "nearest" });
  } else if (e.key === "c" && i >= 0 && rows[i]._f) copy(rows[i]._f.secret, "Value");
});

// ── start ──
$("o-audit").checked = store.get("audit", true);
$("o-verify").checked = store.get("verify", false);
$("o-audit").onchange = e => store.set("audit", e.target.checked);
$("o-verify").onchange = e => store.set("verify", e.target.checked);
$("form").addEventListener("submit", e => { e.preventDefault(); scan($("target").value); });
fetch("/detectors", { headers: { "X-Jsift-Token": TOKEN } }).then(r => r.json()).then(m => {
  $("meta").textContent = nf(m.count) + " detectors";
}).catch(() => {});
render();
loadHistory();
$("target").focus();
