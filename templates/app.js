"use strict";
/* Endpoint paths live here. If your backend is mounted elsewhere (e.g. /api/scan-url), change them in this one object. */
const CFG = { base: "", scan: "/scan-url", analyze: "/analyze-logs", pdf: "/export-pdf", health: "/api/health",
  timeout: 12000, maxBytes: 5 * 1024 * 1024, exts: ["log", "txt", "csv", "json"] };
const $ = (s) => document.querySelector(s);
const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; };
const S = { events: [], total: 0, risk: null, source: "", fileText: "", fileName: "", url: "" };

/* ---------- network ---------- */
async function api(path, opts = {}, retry = 1) {
  for (let i = 0; i <= retry; i++) {
    const c = new AbortController(), t = setTimeout(() => c.abort(), CFG.timeout);
    try {
      const r = await fetch(CFG.base + path, { ...opts, signal: c.signal });
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r;
    } catch (e) { if (i === retry) throw e; } finally { clearTimeout(t); }
  }
}
function setStatus(cls, text) { const b = $("#status"); b.className = "badge " + cls; b.textContent = text; }
async function health() {
  try { await api(CFG.health, {}, 0); setStatus("ok", "Backend connected"); }
  catch { setStatus("bad", "Backend offline"); }
}

/* ---------- analysis rules (used for the offline fallback and for remediation text) ---------- */
const RULES = [
  { re: /failed password|authentication failure|invalid user/i, type: "SSH Brute Force", mitre: "T1110", sev: "high",
    why: "Repeated failed SSH logins from one address are password guessing. If one succeeds, the attacker gets a shell on the server.",
    fix: "sudo apt install fail2ban && sudo systemctl enable --now fail2ban\nSet 'PasswordAuthentication no' and 'PermitRootLogin no' in /etc/ssh/sshd_config, then: sudo systemctl restart ssh" },
  { re: /union\s+select|or\s+1=1|sleep\(\d|information_schema|'\s*--/i, type: "SQL Injection Probe", mitre: "T1190", sev: "critical",
    why: "The request carries SQL syntax in a parameter. If the query is built by string concatenation, an attacker can read or modify the database.",
    fix: "Use parameterized queries:\ncursor.execute('SELECT * FROM items WHERE id = ?', (item_id,))\nAlso run the database user with least privilege." },
  { re: /\.\.[\/\\]|\.\.%2f|\.\.%5c|%2e%2e|%252e/i, type: "Directory Traversal", mitre: "T1190", sev: "critical",
    why: "Dot-dot sequences try to escape the web root and read files such as /etc/passwd or application secrets.",
    fix: "Resolve and check paths before opening:\nreal = os.path.realpath(os.path.join(BASE_DIR, name))\nif not real.startswith(BASE_DIR + os.sep): abort(400)" },
];
const SEV_W = { critical: 25, high: 10, medium: 3, low: 1, info: 0 };
const riskOf = (ev) => Math.min(100, ev.reduce((a, e) => a + (SEV_W[e.sev] || 0), 0));

function analyzeLocal(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim());
  const events = [];
  for (const l of lines) {
    const r = RULES.find((x) => x.re.test(l));
    if (!r) continue;
    const ts = l.match(/\d{4}-\d\d-\d\d[T ][\d:]+|[A-Z][a-z]{2}\s+\d+\s[\d:]+|\d+\/[A-Za-z]{3}\/\d{4}:[\d:]+/);
    const ip = l.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/);
    events.push({ time: ts ? ts[0] : "-", ip: ip ? ip[0] : "-", type: r.type, mitre: r.mitre, sev: r.sev, action: r.fix.split("\n")[0], why: r.why, fix: r.fix });
  }
  return { events, total: lines.length, risk: riskOf(events) };
}
function fromBackend(d) {
  const events = (d.events || d.parsed_events || []).map((e) => {
    const rule = RULES.find((x) => x.type === (e.event_type || e.type));
    return { time: e.timestamp || e.time || "-", ip: e.source_ip || e.ip || "-", type: e.event_type || e.type || "Event",
      mitre: e.mitre_id || (Array.isArray(e.mitre) ? e.mitre[0] : e.mitre) || "-", sev: String(e.severity || "low").toLowerCase(),
      action: e.remediation || e.remediation_action || (rule ? rule.fix.split("\n")[0] : "Review this event"),
      why: e.explanation || e.why || (rule ? rule.why : ""), fix: e.fix || e.command || (rule ? rule.fix : "") };
  });
  return { events, total: d.total_events ?? d.total ?? events.length, risk: d.risk_score ?? d.risk ?? riskOf(events) };
}

/* ---------- rendering ---------- */
function render() {
  const hi = S.events.filter((e) => e.sev === "critical" || e.sev === "high").length;
  $("#kTotal").textContent = S.total;
  $("#kHigh").textContent = hi;
  $("#kRisk").textContent = S.risk === null ? "Awaiting Scan" : Math.round(S.risk);
  const counts = {};
  S.events.forEach((e) => { if (e.mitre && e.mitre !== "-") counts[e.mitre] = (counts[e.mitre] || 0) + 1; });
  const top = Object.entries(counts).sort((a, b) => b[1] - a[1])[0];
  $("#kMitre").textContent = top ? top[0] : (S.risk === null ? "Awaiting Scan" : "None");
  $("#src").textContent = S.source;
  const sev = $("#fsev").value, q = $("#fq").value.trim().toLowerCase();
  const list = S.events.filter((e) => (!sev || e.sev === sev) && (!q || [e.ip, e.type, e.mitre].join(" ").toLowerCase().includes(q)));
  const tb = $("#rows"); tb.replaceChildren();
  if (!list.length) { const tr = el("tr"), td = el("td", "muted", S.risk === null ? "No data yet. Run an analysis or audit a URL." : "No events match the current filter."); td.colSpan = 6; tr.append(td); tb.append(tr); return; }
  list.slice(0, 500).forEach((e) => {
    const tr = el("tr", "ev"); tr.tabIndex = 0;
    [e.time, e.ip, e.type, e.mitre].forEach((v) => tr.append(el("td", "", v)));
    const sc = el("td"); sc.append(el("span", "sev " + e.sev, e.sev)); tr.append(sc);
    tr.append(el("td", "", e.action));
    const d = el("tr", "detail"); d.hidden = true;
    const dc = el("td"); dc.colSpan = 6;
    dc.append(el("div", "", e.why || "No explanation provided."));
    if (e.fix) dc.append(el("code", "", e.fix));
    d.append(dc);
    const tog = () => { d.hidden = !d.hidden; };
    tr.addEventListener("click", tog);
    tr.addEventListener("keydown", (k) => { if (k.key === "Enter" || k.key === " ") { k.preventDefault(); tog(); } });
    tb.append(tr, d);
  });
}
function load(res, source) { S.events = res.events; S.total = res.total; S.risk = res.risk; S.source = source; render(); }

/* ---------- log analysis ---------- */
function pickText() {
  const p = $("#paste");
  return !p.hidden && p.value.trim() ? p.value : S.fileText;
}
async function analyze(text, scenario, file) {
  const btn = $("#analyze"), st = $("#astate");
  if (!text.trim()) { st.textContent = "Add a file or paste log lines first."; return; }
  btn.disabled = true; st.textContent = "Analyzing (the backend may take a few seconds to wake up)";
  try {
    let opts;
    if (file) { const fd = new FormData(); fd.append("file", file); fd.append("scenario", scenario || ""); opts = { method: "POST", body: fd }; }
    else opts = { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ logs: text, scenario: scenario || "" }) };
    const r = await api(CFG.analyze, opts);
    load(fromBackend(await r.json()), "Source: backend analysis");
    st.textContent = "";
  } catch (e) {
    load(analyzeLocal(text), "Source: local fallback analyzer (backend unavailable: " + e.message + "). Results use basic pattern rules only.");
    st.textContent = "";
  } finally { btn.disabled = false; }
}
const PRESETS = {
  ssh: () => Array.from({ length: 14 }, (_, i) => `Dec  6 10:0${i % 10}:1${i % 6} web01 sshd[2${i}1]: Failed password for ${i % 3 ? "root" : "admin"} from 203.0.113.45 port 4${i}12 ssh2`).concat("Dec  6 10:12:40 web01 sshd[300]: Accepted password for deploy from 198.51.100.7 port 51200 ssh2").join("\n"),
  sqli: () => ["/products?id=1' OR 1=1--", "/products?id=1 UNION SELECT username,password FROM users", "/search?q=x';SELECT sleep(5)--", "/products?id=3 AND 1=(SELECT 1 FROM information_schema.tables)", "/products?id=2"].map((p, i) => `198.51.100.23 - - [06/Dec/2026:10:1${i}:05 +0000] "GET ${p} HTTP/1.1" 200 512`).join("\n"),
  trav: () => ["/download?file=../../etc/passwd", "/static/..%2f..%2f..%2fetc/shadow", "/files?name=..\\..\\windows\\win.ini", "/download?file=%2e%2e/%2e%2e/.env", "/static/app.css"].map((p, i) => `192.0.2.66 - - [06/Dec/2026:10:2${i}:11 +0000] "GET ${p} HTTP/1.1" 404 128`).join("\n"),
  clean: () => ["/", "/about", "/static/app.css", "/api/health", "/login"].map((p, i) => `198.51.100.${10 + i} - - [06/Dec/2026:10:3${i}:00 +0000] "GET ${p} HTTP/1.1" 200 1024`).join("\n"),
};

/* ---------- file handling ---------- */
function setFile(f) {
  const info = $("#fileinfo"), pv = $("#preview");
  S.fileText = ""; S.fileName = ""; pv.hidden = true; $("#file").value = f ? $("#file").value : "";
  if (!f) return;
  const ext = f.name.split(".").pop().toLowerCase();
  if (!CFG.exts.includes(ext)) { info.textContent = "Rejected: ." + ext + " is not allowed. Use .log, .txt, .csv or .json."; S.file = null; return; }
  if (f.size > CFG.maxBytes) { info.textContent = "Rejected: file is " + (f.size / 1048576).toFixed(1) + " MB, limit is 5 MB."; S.file = null; return; }
  S.file = f; S.fileName = f.name;
  info.textContent = f.name + " (" + (f.size < 1024 ? f.size + " B" : (f.size / 1024).toFixed(1) + " KB") + ")";
  f.text().then((t) => { S.fileText = t; pv.textContent = t.split(/\r?\n/).slice(0, 5).join("\n"); pv.hidden = false; });
}

/* ---------- URL auditor ---------- */
const HDRS = [["Content-Security-Policy", "default-src 'self'"], ["Strict-Transport-Security", "max-age=63072000; includeSubDomains"], ["X-Frame-Options", "DENY"], ["X-Content-Type-Options", "nosniff"]];
function hdrPresent(d, name) {
  const h = d.headers || d.header_audit || {}, k = name.toLowerCase();
  if (Array.isArray(h)) { const f = h.find((x) => String(x.name || x.header).toLowerCase() === k); return !!f && (f.present ?? f.status === "pass") === true; }
  for (const key in h) if (key.toLowerCase() === k) { const v = h[key]; return v === true || v === "pass" || v === "present" || (v && v.present === true) || (typeof v === "string" && v !== "" && v !== "missing" && v !== "fail"); }
  return false;
}
function pathExposed(d, n) {
  const p = d.exposed_paths || d.paths || [];
  const a = Array.isArray(p) ? p : Object.entries(p).filter(([, v]) => v === true || v === 200 || v === "exposed").map(([k]) => k);
  return a.some((x) => String(x.path || x).includes(n) && x.exposed !== false);
}
function showScan(d, sample) {
  $("#scanOut").hidden = false;
  $("#sCode").textContent = d.status_code ?? d.status ?? "-";
  const lat = d.latency_ms ?? d.response_time_ms;
  $("#sLat").textContent = typeof lat === "number" ? Math.round(lat) + " ms" : "n/a";
  const hu = $("#hdrs"), pu = $("#paths"); hu.replaceChildren(); pu.replaceChildren();
  const events = [];
  const row = (ul, label, ok, good, bad) => { const li = el("li"); li.append(el("span", "", label), el("b", ok ? "pass" : "fail", ok ? good : bad)); ul.append(li); };
  HDRS.forEach(([n, v]) => {
    const ok = hdrPresent(d, n); row(hu, n, ok, "PASS", "MISSING");
    if (!ok) events.push({ time: new Date().toISOString().slice(0, 19), ip: "-", type: "Missing header: " + n, mitre: "-", sev: "medium", action: "Add " + n, why: "The response does not send " + n + ", which removes a browser-side protection.", fix: 'vercel.json:\n{"headers":[{"source":"/(.*)","headers":[{"key":"' + n + '","value":"' + v + '"}]}]}' });
  });
  [".env", ".git"].forEach((n) => {
    const ex = pathExposed(d, n); row(pu, "/" + n, !ex, "NOT EXPOSED", "EXPOSED");
    if (ex) events.push({ time: new Date().toISOString().slice(0, 19), ip: "-", type: "Exposed path: /" + n, mitre: "T1552", sev: "critical", action: "Block /" + n, why: "Secrets or source history are downloadable by anyone.", fix: "Remove the file from the deployment and rotate every secret it contained. Add a rule that returns 404 for /" + n });
  });
  const code = Number(d.status_code ?? d.status);
  if (code >= 500) events.push({ time: new Date().toISOString().slice(0, 19), ip: "-", type: "Server error " + code, mitre: "-", sev: "high", action: "Check deployment logs", why: "The site answered with a server error.", fix: "vercel logs <deployment-url>" });
  const vulns = d.vulnerabilities || [];
  vulns.forEach((v) => events.push({ time: new Date().toISOString().slice(0, 19), ip: "-", type: String(v.name || v.type || v), mitre: v.mitre_id || "-", sev: String(v.severity || "medium").toLowerCase(), action: v.remediation || "Review", why: v.explanation || "", fix: v.fix || "" }));
  load({ events, total: HDRS.length + 2 + vulns.length, risk: d.risk_score ?? riskOf(events) }, sample ? "Source: SAMPLE DATA, not a real scan. The backend was unreachable." : "Source: backend URL audit of " + S.url);
}
async function scan(url) {
  const st = $("#sstate"); S.url = url; st.textContent = "Auditing (the backend may take a few seconds to wake up)";
  try {
    const r = await api(CFG.scan, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url }) });
    showScan(await r.json(), false); st.textContent = "";
  } catch (e) {
    st.textContent = "Backend unreachable (" + e.message + "). Showing clearly labeled sample output so you can explore the layout.";
    showScan({ status_code: 200, headers: { "Strict-Transport-Security": true }, exposed_paths: [] }, true);
  }
}

/* ---------- PDF export ---------- */
async function exportPdf(form) {
  const st = $("#estate");
  if (S.risk === null) { st.textContent = "Run an analysis or URL audit first."; return; }
  const f = new FormData(form), p = new URLSearchParams();
  ["student_name", "roll_number", "course_code"].forEach((k) => p.set(k, f.get(k)));
  p.set("data", JSON.stringify({ risk: S.risk, total: S.total, source: S.source, url: S.url, events: S.events.slice(0, 25).map((e) => ({ t: e.time, ip: e.ip, ty: e.type, m: e.mitre, s: e.sev, a: e.action })) }));
  st.textContent = "Generating PDF";
  try {
    const r = await api(CFG.pdf + "?" + p.toString(), {}, 0);
    const a = el("a"); a.href = URL.createObjectURL(await r.blob()); a.download = "logwatch-lab-report.pdf"; a.click(); URL.revokeObjectURL(a.href);
    st.textContent = ""; $("#exportDlg").close();
  } catch (e) { st.textContent = "Export failed: " + e.message + ". The backend may be starting; try again in a few seconds."; }
}

/* ---------- navigation and wiring ---------- */
function view(v) {
  const main = v === "workspace" || v === "auditor" || v === "lab";
  $("#v-main").hidden = !main; $("#v-privacy").hidden = v !== "privacy"; $("#v-terms").hidden = v !== "terms";
  document.querySelectorAll("#tabs button").forEach((b) => b.toggleAttribute("aria-current", b.dataset.view === v));
  document.querySelectorAll("#tabs button[aria-current]").forEach((b) => b.setAttribute("aria-current", "page"));
  if (v === "auditor") { $("#auditor").scrollIntoView(); $("#url").focus(); } else if (v === "lab") $("#lab").scrollIntoView(); else window.scrollTo(0, 0);
}
document.addEventListener("click", (e) => { const t = e.target.closest("[data-view]"); if (t) { e.preventDefault(); view(t.dataset.view); } });
const drop = $("#drop");
drop.addEventListener("click", () => $("#file").click());
drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("#file").click(); } });
["dragover", "dragenter"].forEach((n) => drop.addEventListener(n, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((n) => drop.addEventListener(n, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", (e) => setFile(e.dataTransfer.files[0]));
$("#file").addEventListener("change", (e) => setFile(e.target.files[0]));
$("#togglePaste").addEventListener("click", () => { const p = $("#paste"); p.hidden = !p.hidden; $("#togglePaste").textContent = p.hidden ? "Paste raw logs instead" : "Hide paste box"; });
$("#analyze").addEventListener("click", () => { const usingPaste = !$("#paste").hidden && $("#paste").value.trim(); analyze(pickText(), "", usingPaste ? null : S.file); });
$("#presets").addEventListener("click", (e) => {
  const b = e.target.closest("[data-p]"); if (!b) return;
  const text = PRESETS[b.dataset.p](); $("#paste").hidden = false; $("#paste").value = text; $("#togglePaste").textContent = "Hide paste box";
  analyze(text, b.dataset.p, null);
});
$("#scanForm").addEventListener("submit", (e) => { e.preventDefault(); scan($("#url").value.trim()); });
$("#fsev").addEventListener("change", render); $("#fq").addEventListener("input", render);
$("#openExport").addEventListener("click", () => { $("#estate").textContent = ""; $("#exportDlg").showModal(); });
$("#cancelExport").addEventListener("click", () => $("#exportDlg").close());
$("#exportForm").addEventListener("submit", (e) => { e.preventDefault(); exportPdf(e.target); });
health(); setInterval(health, 30000); render();
