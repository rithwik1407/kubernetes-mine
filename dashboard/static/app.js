"use strict";
/* K3s Threat Console — live dashboard. One SSE stream (/api/stream) feeds every page;
   pages that need more (tables, model) fetch their own data while they are open. */

// ---------------------------------------------------------------- helpers
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const API = window.IDS_CONFIG.apiBase || "";
const REDUCED = matchMedia("(prefers-reduced-motion: reduce)").matches;
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const nf = new Intl.NumberFormat("en");
const num = v => v == null || isNaN(v) ? "—" : nf.format(Math.round(v));
const pct = (v, d = 0) => v == null || isNaN(v) ? "—" : (v * 100).toFixed(d) + "%";
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const COL = { calm: "#3FB6D0", attack: "#FF5D5D", decoy: "#A78BFA", caution: "#F0B429", ok: "#34C77B", muted: "#7E879D", line: "#262F44", panel2: "#1B2335", text: "#E4E8F1", text2: "#B4BCCE" };
const CLS = { PortScan: "#3FB6D0", BruteForce: "#F0B429", WebAttack: "#FF7AA8", DoS: "#FF8A4C", DDoS: "#FF5D5D", Bot: "#8FA2FF", BENIGN: "#5A6580" };
const clsColor = c => CLS[c] || COL.muted;
const clsTag = c => `<span class="cls" style="--cc:${clsColor(c)}">${esc(c || "—")}</span>`;
const SCEN = {
  port_scan: { name: "Port scan", desc: "TCP connect scan of ports 1–1024 on the pod" },
  brute_force: { name: "Brute force", desc: "Rapid failed logins against the login API" },
  web_attack: { name: "Web attack", desc: "SQL injection and XSS strings in requests" },
  slow_dos: { name: "Slow DoS", desc: "Slowloris: many half-open connections held open" },
  web_recon: { name: "Web recon", desc: "Fast path enumeration (behaviour rules, not the model)" },
  benign: { name: "Normal users", desc: "Low-rate browsing and health checks" },
  decoy_probe: { name: "Decoy probe", desc: "Requests to the deployed decoys" },
};
const APPS = { nodered: { name: "Node-RED", glyph: "NR", color: "#FF6B6B" }, grafana: { name: "Grafana", glyph: "G", color: "#F0B429" }, influxdb: { name: "InfluxDB", glyph: "IX", color: "#A78BFA" } };
const appName = k => (APPS[k] || {}).name || k;
function ago(ts) {
  if (!ts) return "—";
  const s = Math.max(0, (Date.now() - new Date(ts).getTime()) / 1000);
  if (s < 5) return "just now"; if (s < 60) return `${Math.floor(s)} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`; if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(ts).toLocaleDateString();
}
const clock = ts => ts ? new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "—";
const secs = (a, b) => a && b ? (new Date(b) - new Date(a)) / 1000 : null;
const mmss = s => { s = Math.max(0, Math.round(s)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; };

const AUTH = { on: false, role: "admin" };
async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {} };
  if (opts.body !== undefined) { init.body = JSON.stringify(opts.body); init.headers["Content-Type"] = "application/json"; }
  const r = await fetch(API + path, init);
  const text = await r.text();
  let data = null; try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (r.status === 401 && AUTH.on) { location.replace("/login"); throw new Error("login required"); }
  if (!r.ok) {
    let d = data && data.detail; if (Array.isArray(d)) d = d.map(x => x.msg).join("; ");
    throw new Error(d || `${r.status} ${r.statusText}`);
  }
  return data;
}
function toast(msg, kind = "") {
  const el = document.createElement("div"); el.className = `toast ${kind}`; el.innerHTML = `<i></i><div>${esc(msg)}</div>`;
  $("#toasts").append(el); setTimeout(() => { el.style.opacity = "0"; el.style.transition = "opacity .3s"; setTimeout(() => el.remove(), 320); }, 4200);
}
async function busy(btn, fn) {
  const old = btn.innerHTML; btn.disabled = true; btn.innerHTML = `<span class="spin"></span>${esc(btn.textContent.trim())}`;
  try { return await fn(); } finally { btn.disabled = false; btn.innerHTML = old; }
}
// animated number: tweens from the shown value to the new one
const TW = new WeakMap();
function tween(el, to, fmt = num, ms = 650) {
  if (!el) return;
  if (to == null || isNaN(to)) { el.textContent = "—"; TW.set(el, null); return; }
  const from = TW.get(el);
  TW.set(el, to);
  if (from == null || REDUCED || from === to) { el.innerHTML = fmt(to); return; }
  const t0 = performance.now();
  const step = t => { const k = Math.min(1, (t - t0) / ms), e = 1 - Math.pow(1 - k, 3);
    if (TW.get(el) !== to) return; el.innerHTML = fmt(from + (to - from) * e); if (k < 1) requestAnimationFrame(step); };
  requestAnimationFrame(step);
}
function dpr(cv) {
  const r = cv.getBoundingClientRect(), d = Math.min(2, window.devicePixelRatio || 1);
  const w = Math.max(1, Math.round(r.width * d)), h = Math.max(1, Math.round(r.height * d));
  if (cv.width !== w || cv.height !== h) { cv.width = w; cv.height = h; }
  const ctx = cv.getContext("2d"); ctx.setTransform(d, 0, 0, d, 0, 0); return { ctx, w: r.width, h: r.height };
}
function rr(ctx, x, y, w, h, r) { ctx.beginPath(); ctx.roundRect ? ctx.roundRect(x, y, w, h, r) : ctx.rect(x, y, w, h); }

// ---------------------------------------------------------------- state & stream
const S = { snap: {}, page: "overview", connected: false };
const pages = {};
function onSnapshot(snap) {
  S.snap = snap;
  renderChrome(snap);
  for (const [name, p] of Object.entries(pages)) if (p.live && (name === S.page || p.always)) { try { p.live(snap); } catch (e) { console.error(name, e); } }
}
let es = null, pollTimer = null;
function connect() {
  if (es) es.close();
  es = new EventSource(API + "/api/stream");
  es.onopen = () => { S.connected = true; setLive(true); clearInterval(pollTimer); pollTimer = null; };
  es.onmessage = ev => { try { onSnapshot(JSON.parse(ev.data)); } catch (e) { console.error(e); } };
  es.onerror = () => { S.connected = false; setLive(false); };
}
function setLive(on) {
  const c = $("#liveChip"); c.className = "chip " + (on ? "live" : "bad"); c.lastElementChild.textContent = on ? "Live" : "Reconnecting";
}

// top bar: capture, deception, running attack
function renderChrome(s) {
  const cap = s.capture, dec = s.deception, run = s.run;
  if (cap) { const c = $("#capChip"); c.className = "chip " + (cap.running ? "ok" : ""); c.lastElementChild.textContent = cap.running ? `Capturing · ${cap.window_s || "–"} s window` : "Capture off"; }
  if (dec) { const c = $("#decChip"); c.className = "chip " + (dec.enabled ? "decoy" : ""); const n = dec.decoys.length; c.lastElementChild.textContent = dec.enabled ? `Deception armed${n ? ` · ${n} decoy${n > 1 ? "s" : ""}` : ""}` : "Deception off"; }
  const live = runLive(run);
  const rc = $("#runChip"); rc.hidden = !live.active;
  if (live.active) $("#runChipText").textContent = (run.no ? `Run #${run.no} · ` : "") + (live.phase === "running" && live.left > 0 ? `${mmss(live.left)} left` : live.phaseLabel);
  const hot = (s.topology?.edges || []).some(e => e.malicious > 0 && e.rate > 0);
  $("#ovBadge").hidden = !hot || S.page === "overview";
}
const JOB_DONE = st => ["succeeded", "failed", "deleted", "unknown"].includes(st) || String(st || "").startsWith("deleted");
function runLive(run) {
  if (!run) return { active: false, phase: "none" };
  const now = Date.now(), started = new Date(run.started_at).getTime();
  const jobsDone = run.jobs.length > 0 && run.jobs.every(j => JOB_DONE(j.state));
  const ends = run.traffic_ends_at ? new Date(run.traffic_ends_at).getTime() : null;
  const left = ends ? (ends - now) / 1000 : null;
  const st = run.auto_stop?.state;
  let phase;
  if (!run.traffic_started_at && !jobsDone && now - started < 4 * 60e3) phase = "starting";
  else if (!jobsDone && (ends ? left > -60 : now - started < 15 * 60e3)) phase = "running";
  else if (["waiting for Jobs", "draining"].includes(st) && run.capture_running && now - (ends || started) < 3 * 60e3) phase = "finishing";
  else phase = "done";
  const phaseLabel = { starting: "Starting attack pods", running: "Attack running", finishing: "Scoring the last windows", done: "Completed" }[phase];
  return { active: phase !== "done", phase, left, starting: phase === "starting", jobsDone, phaseLabel };
}

// ---- pager: "‹ 1 2 … 9 ›" under a list; onPage(n) is called with the new page
function pagerHTML(page, pages, total, noun) {
  if (pages <= 1) return total ? `<div class="pager"><span class="muted">${num(total)} ${esc(noun)}</span></div>` : "";
  const nums = [...new Set([1, page - 1, page, page + 1, pages].filter(n => n >= 1 && n <= pages))].sort((a, b) => a - b);
  let out = "", prev = 0;
  for (const n of nums) { if (n - prev > 1) out += `<span class="muted">…</span>`; out += `<button class="pg ${n === page ? "on" : ""}" data-p="${n}" ${n === page ? 'aria-current="page"' : ""}>${n}</button>`; prev = n; }
  return `<div class="pager"><span class="muted">${num(total)} ${esc(noun)}</span><span class="pgs"><button class="pg" data-p="${page - 1}" ${page <= 1 ? "disabled" : ""} aria-label="Previous page">‹</button>${out}<button class="pg" data-p="${page + 1}" ${page >= pages ? "disabled" : ""} aria-label="Next page">›</button></span></div>`;
}
function onPager(el, onPage) { el.addEventListener("click", e => { const b = e.target.closest("button[data-p]"); if (b && !b.disabled) onPage(+b.dataset.p); }); }
const pageOf = (rows, page, size) => rows.slice((page - 1) * size, page * size);
const pagesOf = (n, size) => Math.max(1, Math.ceil(n / size));

// ---------------------------------------------------------------- router
function show(target) {
  let [page, arg] = String(target).split("/");
  if (!document.getElementById("p-" + page)) page = "overview";
  if (page === "lab") LAB.view = arg ? arg.replace(/^#/, "") : null;
  S.page = page;
  $$(".page").forEach(p => p.classList.toggle("on", p.id === "p-" + page));
  $$("#nav button").forEach(b => b.classList.toggle("on", b.dataset.page === page));
  $("#title").textContent = document.getElementById("p-" + page).dataset.title;
  const h = "#" + page + (page === "lab" && LAB.view ? "/" + LAB.view : "");
  if (location.hash !== h) history.replaceState(null, "", h);
  for (const [n, p] of Object.entries(pages)) { if (n === page) p.enter?.(); else p.leave?.(); }
  if (S.snap && pages[page]?.live) pages[page].live(S.snap);
  window.scrollTo({ top: 0 });
}
$("#nav").addEventListener("click", e => { const b = e.target.closest("button[data-page]"); if (b) show(b.dataset.page); });
document.addEventListener("click", e => { const g = e.target.closest("[data-go]"); if (g) show(g.dataset.go); });
$("#runChip").addEventListener("click", () => show("lab"));
// a page-local poller that only runs while its page is open
function poller(fn, ms) {
  let t = null;
  return { start() { this.stop(); fn(); t = setInterval(fn, ms); }, stop() { clearInterval(t); t = null; } };
}

// ================================================================ OVERVIEW
// ---- cluster map: canvas, three columns, particles along each edge at the live flow rate
const MapView = (() => {
  const cv = $("#mapCv"), wrap = $("#mapWrap"), tip = $("#mapTip");
  let data = { nodes: [], edges: [] }, layout = new window.Map(), parts = [], last = performance.now(), hover = null, W = 0, H = 0;
  const pos = new window.Map();           // animated positions
  const COLS = [{ role: ["attacker", "client"], title: "Traffic sources" }, { role: ["target"], title: "Lab apps" }, { role: ["decoy"], title: "Decoys" }];
  function set(t) { data = t || { nodes: [], edges: [] }; relayout(); }
  function relayout() {
    const { w, h } = dpr(cv); W = w; H = h;
    const vertical = w < 620;
    layout.clear();
    COLS.forEach((col, ci) => {
      const list = data.nodes.filter(n => col.role.includes(n.role))
        .sort((a, b) => (a.role === "client") - (b.role === "client") || String(a.label).localeCompare(b.label) || String(a.pod).localeCompare(b.pod));
      const n = list.length, top = 92, bot = h - 62;
      // many pods in one column: smaller cards, then two sub-columns
      const twoCols = !vertical && n > 7, rows = twoCols ? Math.ceil(n / 2) : n;
      const compact = vertical ? true : (bot - top) / Math.max(1, rows - 1) < 54;
      list.forEach((node, i) => {
        let x, y;
        if (!vertical) {
          const r = twoCols ? Math.floor(i / 2) : i, c = twoCols ? i % 2 : 0;
          x = [0.16, 0.5, 0.84][ci] * w + (twoCols ? (c ? 54 : -54) : 0);
          y = rows === 1 ? (top + bot) / 2 : rows < 4 ? top + (bot - top) * ((r + 0.5) / rows) : top + (bot - top) * (r / (rows - 1));
        } else {
          // narrow screens: sources wrap into a grid at the top, apps in the middle, decoys below
          const cw = compact ? 104 : 132, per = Math.max(1, Math.min(n, Math.floor((w - 12) / cw))), rowsV = Math.ceil(n / per);
          const r = Math.floor(i / per), c = i % per, inRow = Math.min(per, n - r * per);
          const band = [[34, h * 0.46], [h * 0.58, h * 0.68], [h * 0.84, h * 0.9]][ci];
          y = rowsV === 1 ? (band[0] + band[1]) / 2 : band[0] + 14 + (band[1] - band[0] - 28) * (r / (rowsV - 1));
          x = w / 2 + (c - (inRow - 1) / 2) * cw;
        }
        layout.set(node.id, { x, y, node, col: ci, compact, narrow: twoCols || (vertical && compact) });
        if (!pos.has(node.id)) pos.set(node.id, { x: ci === 2 && !vertical ? w + 60 : x, y, a: 0 });
      });
    });
    for (const k of [...pos.keys()]) if (!layout.has(k)) pos.delete(k);
    data.vertical = vertical;
  }
  function edgePath(a, b) {
    if (data.vertical) { const my = (a.y + b.y) / 2; return [a.x, a.y + 18, a.x, my, b.x, my, b.x, b.y - 18]; }
    const ha = (a.hw || 62), hb = (b.hw || 62), mx = (a.x + b.x) / 2; return [a.x + ha, a.y, mx, a.y, mx, b.y, b.x - hb, b.y];
  }
  function bez(p, t) {
    const u = 1 - t; return [u * u * u * p[0] + 3 * u * u * t * p[2] + 3 * u * t * t * p[4] + t * t * t * p[6], u * u * u * p[1] + 3 * u * u * t * p[3] + 3 * u * t * t * p[5] + t * t * t * p[7]];
  }
  const l_len = l => l ? l.p.length : 1;
  function edgeColor(e) { return e.redirect ? COL.decoy : e.malicious > 0 ? COL.attack : COL.calm; }
  function frame(now) {
    const dt = Math.min(0.05, (now - last) / 1000); last = now;
    const { ctx } = dpr(cv); const w = W, h = H;
    ctx.clearRect(0, 0, w, h);
    // column titles
    ctx.font = "600 12px Manrope, sans-serif"; ctx.fillStyle = COL.muted; ctx.textAlign = "center";
    if (!data.vertical) COLS.forEach((c, i) => ctx.fillText(c.title, [0.16, 0.5, 0.84][i] * w, 34));
    // ease positions
    for (const [id, L] of layout) { const p = pos.get(id); const k = REDUCED ? 1 : 1 - Math.pow(0.001, dt); p.x += (L.x - p.x) * k; p.y += (L.y - p.y) * k; p.a += (1 - p.a) * k; p.hw = L.narrow ? 50 : 62; }
    // edges
    const live = [];
    for (const e of data.edges) {
      const A = pos.get(e.src), B = pos.get(e.dst); if (!A || !B) continue;
      const V = e.via && pos.get(e.via);
      const p = V ? [edgePath(A, V), edgePath(V, B)] : [edgePath(A, B)], col = edgeColor(e);
      const width = 1.5 + Math.min(4, Math.log2(1 + (e.rate || 0)) * 1.2);
      ctx.save(); ctx.strokeStyle = col; ctx.globalAlpha = e.rate > 0 ? 0.55 : 0.22; ctx.lineWidth = width;
      if (e.redirect) ctx.setLineDash([7, 6]);
      ctx.beginPath(); for (const q of p) { ctx.moveTo(q[0], q[1]); ctx.bezierCurveTo(q[2], q[3], q[4], q[5], q[6], q[7]); } ctx.stroke(); ctx.restore();
      live.push({ e, p, col });
      // spawn particles proportional to rate (visual rate capped)
      if (!REDUCED && e.rate > 0) { const want = Math.min(14, 0.6 + e.rate * 0.6) * dt; e._acc = (e._acc || 0) + want; while (e._acc >= 1) { e._acc -= 1; parts.push({ k: `${e.src}>${e.dst}`, t: 0, v: 0.45 + Math.random() * 0.35, j: (Math.random() - 0.5) * 5 }); } }
    }
    // particles
    const byKey = new window.Map(live.map(l => [`${l.e.src}>${l.e.dst}`, l]));
    parts = parts.filter(pt => pt.t < 1 && byKey.has(pt.k));
    for (const pt of parts) {
      pt.t += pt.v * dt / l_len(byKey.get(pt.k)); const l = byKey.get(pt.k), seg = l.p.length, u = Math.min(1, pt.t) * seg, si = Math.min(seg - 1, Math.floor(u));
      const [x, y] = bez(l.p[si], u - si);
      ctx.save(); ctx.fillStyle = l.col; ctx.shadowColor = l.col; ctx.shadowBlur = 10; ctx.globalAlpha = Math.sin(Math.PI * Math.min(1, pt.t)) * 0.95 + 0.05;
      ctx.beginPath(); ctx.arc(x, y + pt.j * (data.vertical ? 0 : 1), 2.6, 0, 7); ctx.fill(); ctx.restore();
    }
    // nodes
    for (const [id, L] of layout) {
      const p = pos.get(id), n = L.node; drawNode(ctx, p.x, p.y, n, p.a, hover === id, now, L.compact, L.narrow);
    }
    if (!data.nodes.length) { ctx.fillStyle = COL.muted; ctx.font = "600 14px Manrope"; ctx.textAlign = "center"; ctx.fillText("Waiting for the cluster…", w / 2, h / 2); }
    else if (!data.nodes.some(n => n.role === "decoy") && !data.vertical) {
      ctx.save(); ctx.strokeStyle = "rgba(167,139,250,.35)"; ctx.setLineDash([5, 6]); ctx.lineWidth = 1.2; rr(ctx, 0.84 * w - 70, h / 2 - 40, 140, 80, 14); ctx.stroke(); ctx.restore();
      ctx.fillStyle = COL.muted; ctx.font = "600 12px Manrope"; ctx.textAlign = "center"; ctx.fillText("Appear when an", 0.84 * w, h / 2 - 4); ctx.fillText("attack is engaged", 0.84 * w, h / 2 + 13);
    }
    requestAnimationFrame(frame);
  }
  function drawNode(ctx, x, y, n, a, hot, now, compact, narrow) {
    const role = n.role, col = role === "decoy" ? COL.decoy : role === "target" ? COL.calm : (role === "attacker" ? COL.attack : COL.ok);
    const w = narrow ? 100 : 124, h = compact ? 28 : 44;
    ctx.save(); ctx.globalAlpha = a;
    if (n.engaged || (role === "attacker" && n.severity !== "benign")) { // pulsing halo
      const k = REDUCED ? 0.5 : (Math.sin(now / 320) + 1) / 2; ctx.shadowColor = n.engaged ? COL.decoy : COL.attack; ctx.shadowBlur = 12 + k * 16;
    }
    rr(ctx, x - w / 2, y - h / 2, w, h, 12); ctx.fillStyle = hot ? "#26304A" : "#1B2335"; ctx.fill(); ctx.shadowBlur = 0;
    ctx.lineWidth = n.engaged ? 2 : 1.2; ctx.strokeStyle = n.engaged ? COL.decoy : (role === "attacker" ? "rgba(255,93,93,.75)" : role === "decoy" ? "rgba(167,139,250,.8)" : "#34405B");
    if (role === "decoy") ctx.setLineDash([5, 4]); ctx.stroke(); ctx.setLineDash([]);
    // glyph
    const gx = x - w / 2 + (compact ? 15 : 22); ctx.beginPath(); ctx.arc(gx, y, compact ? 8 : 11, 0, 7); ctx.fillStyle = col + "33"; ctx.fill();
    ctx.beginPath(); ctx.arc(gx, y, compact ? 3 : 4, 0, 7); ctx.fillStyle = col; ctx.fill();
    ctx.textAlign = "left"; ctx.fillStyle = COL.text; ctx.font = `700 ${compact ? 11.5 : 12.5}px Manrope, sans-serif`;
    const title = role === "target" ? appName(n.label) : role === "decoy" ? `${n.label} decoy` : (SCEN[n.label]?.name || n.label);
    const tx = gx + (compact ? 13 : 17), room = w - (tx - (x - w / 2)) - 8;
    if (compact) { ctx.fillText(fit(ctx, title, room), tx, y + 4); }
    else { ctx.fillText(fit(ctx, title, room), tx, y - 2); ctx.fillStyle = COL.muted; ctx.font = "500 10.5px 'JetBrains Mono', monospace"; ctx.fillText(fit(ctx, n.ip, room), tx, y + 13); }
    if (n.engaged && !compact) { ctx.fillStyle = COL.decoy; ctx.font = "700 10.5px Manrope"; ctx.textAlign = "center"; ctx.fillText("in a decoy", x, y - h / 2 - 6); }
    ctx.restore();
  }
  function fit(ctx, s, max) { s = String(s ?? ""); if (ctx.measureText(s).width <= max) return s; while (s.length > 3 && ctx.measureText(s + "…").width > max) s = s.slice(0, -1); return s + "…"; }
  function hit(mx, my) { for (const [id, L] of layout) { const p = pos.get(id); if (Math.abs(mx - p.x) < (L.narrow ? 50 : 62) && Math.abs(my - p.y) < (L.compact ? 14 : 22)) return id; } return null; }
  cv.addEventListener("mousemove", ev => {
    const r = cv.getBoundingClientRect(), id = hit(ev.clientX - r.left, ev.clientY - r.top); hover = id;
    cv.style.cursor = id && layout.get(id).node.role === "target" ? "pointer" : "default";
    if (!id) { tip.classList.remove("on"); return; }
    const n = layout.get(id).node, p = pos.get(id);
    const out = data.edges.filter(e => e.src === id || e.dst === id);
    const flows = out.reduce((s, e) => s + e.flows, 0), mal = out.reduce((s, e) => s + e.malicious, 0);
    const cls = out.find(e => e.class)?.class;
    tip.innerHTML = `<b>${esc(n.role === "target" ? appName(n.label) : n.pod || n.label)}</b><div class="mono muted">${esc(n.namespace || "")} · ${esc(n.ip)}</div>
      <div style="margin-top:6px">${num(flows)} flows in the last 30 s${mal ? ` · <span style="color:#FF9090">${num(mal)} attack</span>` : ""}</div>
      ${cls ? `<div style="margin-top:3px">${clsTag(cls)}</div>` : ""}${n.engaged ? `<div style="color:#C4B2FD;margin-top:3px">Diverted to a decoy</div>` : ""}
      ${n.role === "target" ? `<div class="muted" style="margin-top:4px">Click to open the app</div>` : ""}`;
    tip.style.left = p.x + "px"; tip.style.top = (p.y - 20) + "px"; tip.classList.add("on");
  });
  cv.addEventListener("mouseleave", () => { hover = null; tip.classList.remove("on"); });
  cv.addEventListener("click", ev => {
    const r = cv.getBoundingClientRect(), id = hit(ev.clientX - r.left, ev.clientY - r.top);
    const n = id && layout.get(id).node; if (n && n.role === "target") openApp(n.label);
  });
  new ResizeObserver(() => relayout()).observe(wrap);
  requestAnimationFrame(frame);
  return { set };
})();
const APP_URLS = {};
function openApp(key) { const u = APP_URLS[key]; if (u) window.open(u, "_blank", "noopener"); else toast(`${appName(key)} has no local address yet. Start the target apps on the Cluster page.`); }

// ---- traffic chart: up to 3 hours kept, a time window you can move (two-finger swipe, drag)
// and zoom (pinch / Ctrl + scroll); it follows live time until you move it.
// Shared gesture handling for time charts: horizontal wheel or Shift+wheel pans, Ctrl+wheel
// (a trackpad pinch) zooms, vertical wheel scrolls the page as usual, drag pans, dblclick resets.
function timeGestures(cv, getView, setView, limits, onReset) {
  const L = 44, R = 10;
  const width = () => cv.getBoundingClientRect().width - L - R;
  cv.addEventListener("wheel", e => {
    const v = getView(); if (!v) return;
    const span = v[1] - v[0];
    if (e.ctrlKey || e.metaKey) {
      e.preventDefault();
      const r = cv.getBoundingClientRect(), f = Math.min(1, Math.max(0, (e.clientX - r.left - L) / width()));
      const at = v[0] + f * span, k = Math.exp(e.deltaY * 0.01);
      let ns = Math.min(limits().max, Math.max(limits().min, span * k));
      setView([at - f * ns, at - f * ns + ns]);
    } else if (Math.abs(e.deltaX) > Math.abs(e.deltaY) || e.shiftKey) {
      e.preventDefault();
      const d = (e.shiftKey && !e.deltaX ? e.deltaY : e.deltaX) / width() * span;
      setView([v[0] + d, v[1] + d]);
    }
  }, { passive: false });
  let drag = null;
  cv.addEventListener("pointerdown", e => { if (e.pointerType === "touch") return; const v = getView(); if (!v) return; drag = { x: e.clientX, v: v.slice() }; cv.setPointerCapture(e.pointerId); cv.parentElement.classList.add("drag"); });
  cv.addEventListener("pointermove", e => { if (!drag) return; const d = -(e.clientX - drag.x) / width() * (drag.v[1] - drag.v[0]); setView([drag.v[0] + d, drag.v[1] + d]); });
  const end = () => { drag = null; cv.parentElement.classList.remove("drag"); };
  cv.addEventListener("pointerup", end); cv.addEventListener("pointercancel", end);
  // touch: one-finger horizontal swipe pans (vertical still scrolls the page)
  let t0 = null;
  cv.addEventListener("touchstart", e => { if (e.touches.length === 1) { const v = getView(); t0 = v && { x: e.touches[0].clientX, y: e.touches[0].clientY, v: v.slice(), on: false }; } }, { passive: true });
  cv.addEventListener("touchmove", e => { if (!t0 || e.touches.length !== 1) return; const dx = e.touches[0].clientX - t0.x, dy = e.touches[0].clientY - t0.y;
    if (!t0.on && Math.abs(dx) > 8 && Math.abs(dx) > Math.abs(dy)) t0.on = true;
    if (t0.on) { e.preventDefault(); const d = -dx / width() * (t0.v[1] - t0.v[0]); setView([t0.v[0] + d, t0.v[1] + d]); } }, { passive: false });
  cv.addEventListener("touchend", () => { t0 = null; });
  cv.addEventListener("dblclick", () => onReset());
}
function trafficChart(cv, tipEl) {
  const M = { data: new window.Map(), follow: true, span: 10 * 60e3, end: Date.now(), hover: null, shown: new window.Map() };
  function merge(buckets) {
    for (const b of buckets) M.data.set(new Date(b.t).getTime(), { t: new Date(b.t).getTime(), benign: b.benign, mal: b.malicious, on: b.capture_on });
    const cut = Date.now() - 3 * 3600e3; for (const k of M.data.keys()) if (k < cut) M.data.delete(k);
    draw();
  }
  const view = () => { const e = M.follow ? Date.now() : M.end; return [e - M.span, e]; };
  function setView(v) {
    const now = Date.now(), oldest = Math.min(...M.data.keys(), now - M.span);
    let [a, b] = v; const span = b - a;
    if (b > now) { b = now; a = now - span; } if (a < oldest - 60e3) { a = oldest - 60e3; b = a + span; }
    M.span = span; M.end = b; M.follow = now - b < 15e3;
    $("#trafLive").hidden = M.follow; draw(); syncLabel();
  }
  function syncLabel() {
    const v = view(), f = t => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    $("#trafSub").textContent = M.follow ? `Flows scored every 10 seconds, last ${Math.round(M.span / 60e3)} min, live` : `${f(v[0])} – ${f(v[1])}`;
    $$("#trafRange button").forEach(b => b.classList.toggle("on", +b.dataset.m * 60e3 === Math.round(M.span / 60e3) * 60e3));
  }
  function draw() {
    const { ctx, w, h } = dpr(cv); ctx.clearRect(0, 0, w, h);
    const [a, b] = view(), pts = [...M.data.values()].filter(p => p.t >= a - 20e3 && p.t <= b + 20e3).sort((x, y) => x.t - y.t);
    const L = 44, R = 10, T = 10, B = 24, pw = w - L - R, ph = h - T - B;
    if (!pts.length) { ctx.fillStyle = COL.muted; ctx.font = "600 13px Manrope"; ctx.textAlign = "center"; ctx.fillText("No traffic in this time range", w / 2, h / 2); return; }
    // values ease towards new numbers so live updates glide instead of jumping
    for (const p of pts) { const s = M.shown.get(p.t) || { benign: 0, mal: 0 }; const k = REDUCED ? 1 : 0.25; s.benign += (p.benign - s.benign) * k; s.mal += (p.mal - s.mal) * k; M.shown.set(p.t, s); }
    const val = p => M.shown.get(p.t);
    const max = Math.max(5, ...pts.map(p => val(p).benign + val(p).mal)) * 1.12;
    const X = t => L + ((t - a) / (b - a)) * pw, Y = v => T + ph - (v / max) * ph;
    ctx.font = "500 11px Manrope"; ctx.strokeStyle = COL.line; ctx.lineWidth = 1;
    for (let g = 0; g <= 3; g++) { const v = (max / 1.12) * g / 3, y = Y(v); ctx.beginPath(); ctx.moveTo(L, y); ctx.lineTo(w - R, y); ctx.stroke(); ctx.fillStyle = COL.muted; ctx.textAlign = "right"; ctx.fillText(num(v), L - 8, y + 4); }
    ctx.save(); ctx.beginPath(); ctx.rect(L, 0, pw, h); ctx.clip();
    const bw = Math.max(1, (10e3 / (b - a)) * pw);
    pts.forEach(p => { if (!p.on) { ctx.fillStyle = "rgba(255,255,255,.025)"; ctx.fillRect(X(p.t) - bw / 2, T, bw, ph); } });
    const smooth = pp => { ctx.moveTo(pp[0][0], pp[0][1]); for (let i = 1; i < pp.length; i++) { const [x0, y0] = pp[i - 1], [x1, y1] = pp[i], mx = (x0 + x1) / 2; ctx.bezierCurveTo(mx, y0, mx, y1, x1, y1); } };
    const layer = (top, bottom, col) => {
      const tp = pts.map(p => [X(p.t), Y(top(val(p)))]), bt = pts.map(p => [X(p.t), Y(bottom(val(p)))]).reverse();
      const g = ctx.createLinearGradient(0, T, 0, T + ph); g.addColorStop(0, col + "AA"); g.addColorStop(1, col + "10");
      ctx.beginPath(); smooth(tp); for (const [x, y] of bt) ctx.lineTo(x, y); ctx.closePath(); ctx.fillStyle = g; ctx.fill();
      ctx.beginPath(); smooth(tp); ctx.strokeStyle = col; ctx.lineWidth = 2; ctx.stroke();
    };
    layer(p => p.benign + p.mal, p => p.benign, COL.attack);
    layer(p => p.benign, () => 0, COL.calm);
    if (M.hover != null) { const p = pts.find(q => q.t === M.hover); if (p) { const x = X(p.t); ctx.strokeStyle = "rgba(228,232,241,.35)"; ctx.setLineDash([3, 4]); ctx.beginPath(); ctx.moveTo(x, T); ctx.lineTo(x, T + ph); ctx.stroke(); ctx.setLineDash([]);
      [[val(p).benign, COL.calm], [val(p).benign + val(p).mal, COL.attack]].forEach(([v, c]) => { ctx.beginPath(); ctx.arc(x, Y(v), 4, 0, 7); ctx.fillStyle = c; ctx.fill(); }); } }
    ctx.restore();
    ctx.fillStyle = COL.muted; ctx.textAlign = "center"; ctx.font = "500 11px Manrope";
    const long = b - a > 30 * 60e3; [0, .5, 1].forEach(k => ctx.fillText(new Date(a + (b - a) * k).toLocaleTimeString([], long ? { hour: "2-digit", minute: "2-digit" } : { hour: "2-digit", minute: "2-digit", second: "2-digit" }), L + pw * k, h - 6));
  }
  timeGestures(cv, view, setView, () => ({ min: 2 * 60e3, max: 3 * 3600e3 }), () => { M.follow = true; M.span = 10 * 60e3; $("#trafLive").hidden = true; draw(); syncLabel(); });
  cv.addEventListener("mousemove", ev => {
    const r = cv.getBoundingClientRect(), [a, b] = view(), t = a + ((ev.clientX - r.left - 44) / (r.width - 54)) * (b - a);
    let best = null; for (const k of M.data.keys()) if (k >= a && k <= b && (best == null || Math.abs(k - t) < Math.abs(best - t))) best = k;
    if (best == null) { M.hover = null; tipEl.classList.remove("on"); draw(); return; }
    M.hover = best; draw(); const p = M.data.get(best);
    tipEl.innerHTML = `<b>${new Date(p.t).toLocaleTimeString()}</b><br><span style="color:${COL.calm}">●</span> ${num(p.benign)} normal &nbsp;<span style="color:${COL.attack}">●</span> ${num(p.mal)} attack${p.on ? "" : "<br><span class='muted'>capture off</span>"}`;
    tipEl.style.left = Math.min(r.width - 180, Math.max(0, ev.clientX - r.left + 12)) + "px"; tipEl.classList.add("on");
  });
  cv.addEventListener("mouseleave", () => { M.hover = null; tipEl.classList.remove("on"); draw(); });
  $("#trafRange").addEventListener("click", e => { const b = e.target.closest("button"); if (!b) return; const span = +b.dataset.m * 60e3; const [, end] = view(); setView([end - span, end]); });
  $("#trafLive").addEventListener("click", () => { M.follow = true; $("#trafLive").hidden = true; draw(); syncLabel(); });
  new ResizeObserver(() => draw()).observe(cv.parentElement);
  // keep easing and keep the live edge moving
  (function tick() { if (S.page === "overview") draw(); setTimeout(tick, REDUCED ? 2000 : 120); })();
  syncLabel();
  return { merge, async loadHistory() { try { merge((await api("/api/live/activity?minutes=180&bucket=10")).buckets); } catch { } } };
}
const traffic = trafficChart($("#trafCv"), $("#trafTip"));

const EV_ICON = {
  attack: '<svg viewBox="0 0 24 24"><path d="M12 3l9 16H3z"/><path d="M12 10v4M12 17v.5"/></svg>',
  decoy: '<svg viewBox="0 0 24 24"><path d="M12 3l8 3.5V12c0 4.7-3.4 8-8 9.5-4.6-1.5-8-4.8-8-9.5V6.5z"/></svg>',
  caution: '<svg viewBox="0 0 24 24"><path d="M4 12h3l2-5 3 10 2-5h6"/></svg>',
};
let seenEvents = new Set();
function renderFeed(events) {
  const ul = $("#feed"); if (!events) return;
  if (!events.length) { ul.innerHTML = `<li class="empty" style="display:block"><b>No events yet</b>Launch an attack from the Attack lab to see detections here.</li>`; return; }
  const first = seenEvents.size === 0;
  ul.innerHTML = events.slice(0, 14).map(e => {
    const key = `${e.ts}|${e.kind}|${e.title}|${e.src_ip}|${e.dst_ip}`;
    const fresh = !first && !seenEvents.has(key); seenEvents.add(key);
    const kind = e.kind === "deception" ? "decoy" : e.kind === "detection" ? "attack" : "caution";
    const title = e.kind === "detection" ? `${e.title} detected` : e.kind === "deception" ? `Deception: ${String(e.title).replace(/_/g, " ").trim()}` : e.title;
    const sub = [e.src_ip, e.dst_ip && `→ ${e.dst_ip}${e.dst_port ? ":" + e.dst_port : ""}`, e.confidence != null && `${pct(e.confidence)} sure`, e.n > 1 && `${num(e.n)} flows`].filter(Boolean).join("  ");
    return `<li class="${fresh ? "new" : ""}"><span class="ic ${kind}">${EV_ICON[kind]}</span><div><div class="t">${esc(title)}</div><div class="s mono">${esc(sub)}</div></div><span class="when">${esc(ago(e.ts))}</span></li>`;
  }).join("");
  if (seenEvents.size > 400) seenEvents = new Set([...seenEvents].slice(-200));
}

function threatLevel(s) {
  const edges = s.topology?.edges || [];
  const malRate = edges.filter(e => e.malicious > 0).reduce((a, e) => a + (e.rate || 0), 0);
  const attackers = new Set(edges.filter(e => e.malicious > 0 && e.rate > 0).map(e => e.src)).size;
  const engaged = (s.deception?.engagements || []).filter(e => e.state === "active").length;
  let lvl = "calm", word = "All quiet", why = "No attack traffic in the last 30 seconds", score = 0.06;
  if (attackers || malRate > 0) { lvl = "attack"; word = "Under attack"; score = Math.min(1, 0.55 + malRate / 40);
    why = `${attackers || "An"} attacker${attackers === 1 ? "" : "s"} sending ${malRate.toFixed(1)} attack flows/s`; }
  else if (engaged || edges.some(e => e.malicious > 0)) { lvl = "elevated"; word = "Contained"; score = 0.35; why = engaged ? `${engaged} attacker${engaged > 1 ? "s" : ""} held in decoys` : "Attack traffic seen in the last 30 seconds"; }
  if (lvl === "attack" && engaged) why += ` · ${engaged} diverted`;
  return { lvl, word, why, score };
}

const ovPoll = poller(() => traffic.loadHistory(), 60000);
pages.overview = {
  always: false,
  enter() { ovPoll.start(); },
  leave() { ovPoll.stop(); },
  live(s) {
    if (s.topology) MapView.set(s.topology);
    const tl = threatLevel(s);
    const L = $("#level"); L.className = "level " + tl.lvl; $("#levelWord").textContent = tl.word; $("#levelWhy").textContent = tl.why;
    const bar = $("#levelBar"); bar.style.width = (tl.score * 100) + "%"; bar.style.background = tl.lvl === "attack" ? COL.attack : tl.lvl === "elevated" ? COL.caution : COL.ok;
    const m = s.metrics;
    if (m) {
      tween($("#stFlows"), m.total_flows); $("#stFlowsD").textContent = `${num(m.packets_captured)} packets captured`;
      tween($("#stMal"), m.malicious_flows); $("#stMalD").textContent = m.malicious_rate != null ? `${pct(m.malicious_rate, 1)} of all flows` : " ";
      const lat = m.detection_latency_s || {};
      tween($("#stLat"), lat.mean_s, v => `${v.toFixed(1)}<small>s</small>`); $("#stLatD").textContent = lat.last_s != null ? `last ${lat.last_s.toFixed(1)} s · model ${Math.round(lat.model_ms_mean || 0)} ms` : "no windows scored yet";
    }
    const d = s.deception;
    if (d) {
      tween($("#stDec"), d.decoys.length); const act = d.engagements.filter(e => e.state === "active").length;
      $("#stDecD").textContent = d.enabled ? (act ? `${act} attacker${act > 1 ? "s" : ""} engaged` : "armed, waiting") : "deception is off";
      const engs = d.engagements.slice(0, 3);
      $("#ovDec").innerHTML = !d.enabled ? `<div class="empty"><b>Deception is off</b><button class="btn sm violet" data-go="deception" style="margin-top:10px">Turn it on</button></div>`
        : !engs.length ? `<div class="empty"><b>Armed</b>A decoy is deployed as soon as an attack is detected.</div>`
        : engs.map(e => { const t = secs(e.started_at, e.redirected_at);
            return `<div style="display:grid;grid-template-columns:1fr auto;gap:2px 10px;padding:8px 0;border-bottom:1px solid var(--line)"><div style="font-weight:700;font-size:13px">${clsTag(e.class)} <span class="muted" style="font-weight:600">→ ${esc(appName(e.target))}</span></div>${e.state !== "active" ? `<span class="tag">Released</span>` : e.redirected_at ? `<span class="tag decoy">Diverted</span>` : `<span class="tag caution">Engaged</span>`}
              <div class="muted mono" style="font-size:11.5px">${esc(e.src_ip)} · ${t != null ? `diverted in ${t.toFixed(0)} s` : "waiting for decoy"}</div><span class="muted" style="font-size:11.5px">${num(e.decoy_flows)} decoy flows</span></div>`; }).join("");
    }
    if (s.activity) traffic.merge(s.activity.buckets);
    renderFeed(s.events);
    const by = (s.threats?.total?.by_class) || {}, tot = Object.values(by).reduce((a, b) => a + b, 0);
    const rows = Object.entries(by).sort((a, b) => b[1] - a[1]);
    $("#mix").innerHTML = rows.length ? rows.map(([c, n]) => `<div class="row">${clsTag(c)}<div class="track"><span style="width:${(n / tot) * 100}%;background:${clsColor(c)}"></span></div><div class="n">${num(n)}</div></div>`).join("")
      : `<div class="empty"><b>No attacks detected yet</b></div>`;
    renderPipe(s);
    renderNow(s);
  },
};
function renderNow(s) {
  const t = s.topology; if (!t) return;
  const byIp = Object.fromEntries(t.nodes.map(n => [n.ip, n]));
  const src = {};
  for (const e of t.edges) { const n = byIp[e.src]; if (!n || n.role === "target" || n.role === "decoy") continue;
    const x = src[e.src] ||= { n, rate: 0, mal: 0, cls: null, to: new Set(), decoy: false };
    x.rate += e.rate || 0; x.mal += e.malicious; x.cls = x.cls || e.class; if (e.redirect) x.decoy = true;
    const d = byIp[e.via || e.dst]; if (d && d.role === "target") x.to.add(appName(d.label)); }
  const list = Object.values(src).sort((a, b) => b.mal - a.mal || b.rate - a.rate).slice(0, 6);
  $("#nowN").textContent = list.length ? `· ${list.length}` : "";
  $("#nowList").innerHTML = list.length ? list.map(x => {
    const name = SCEN[x.n.label]?.name || x.n.label, state = x.n.engaged || x.decoy ? `<span class="tag decoy">In a decoy</span>` : x.mal ? `<span class="tag attack">Attacking</span>` : `<span class="tag calm">Normal</span>`;
    return `<div class="src"><b>${esc(name)} <span class="muted mono" style="font-weight:500">${esc(x.n.ip)}</span></b>${state}<span class="muted">${x.cls ? clsTag(x.cls) + " " : ""}→ ${esc([...x.to].join(", ") || "decoy")}</span><span class="r">${(x.rate).toFixed(1)}<span class="muted" style="font-weight:600"> flows/s</span></span></div>`; }).join("")
    : `<div class="muted" style="font-size:12.5px;padding:6px 0">No traffic in the last 30 seconds</div>`;
}
function renderPipe(s) {
  const comp = Object.fromEntries((s.health?.components || []).map(c => [c.component, c]));
  const cap = s.capture || {}, m = s.metrics || {};
  const st = (c) => !c ? "idle" : c.status === "ok" ? "ok" : c.status === "warn" || c.status === "degraded" ? "warn" : "bad";
  const items = [
    ["Kubernetes", st(comp.kubernetes), comp.kubernetes?.detail],
    ["Packet capture", cap.running ? "ok" : "idle", cap.running ? `${cap.interface || "cni0"} · window ${cap.window_s} s` : "starts with each attack run"],
    ["Flow extraction", st(comp.cicflowmeter), comp.cicflowmeter ? "CICFlowMeter ready" : null],
    ["ML model", st(comp.model), comp.model?.detail],
    ["Deception", s.deception?.enabled ? "ok" : "idle", s.deception?.enabled ? `${s.deception.decoys.length} decoy pods` : "off"],
  ];
  $("#ovPipe").innerHTML = items.map(([n, k, d]) => `<div class="st ${k}"><span class="o"></span><span>${esc(n)}</span><span class="x" title="${esc(d || "")}">${esc(d || "—")}</span></div>`).join("");
}

// ================================================================ ATTACK LAB
const LAB = { scenarios: {}, targets: {}, selS: new Set(["port_scan"]), selT: new Set(["nodered"]), params: [] };
const ORDER = ["port_scan", "brute_force", "web_attack", "slow_dos", "web_recon", "benign"];
async function loadLab() {
  try {
    const d = await api("/api/trafficlab/scenarios");
    LAB.scenarios = d.scenarios; LAB.targets = d.targets || {}; LAB.params = d.generator_params || d.params || [];
  } catch (e) { $("#labErr").textContent = e.message; return; }
  const keys = ORDER.filter(k => LAB.scenarios[k]).concat(Object.keys(LAB.scenarios).filter(k => !ORDER.includes(k) && k !== "decoy_probe"));
  $("#atkList").innerHTML = keys.map(k => { const sc = LAB.scenarios[k], meta = SCEN[k] || { name: k, desc: sc.description };
    const benign = sc.expect_class === "BENIGN";
    return `<button class="atk ${benign ? "benign" : ""}" data-k="${esc(k)}" aria-pressed="false"><span class="tick"><svg viewBox="0 0 24 24"><path d="M5 12l5 5 9-10"/></svg></span><b>${esc(meta.name)}</b><p>${esc(meta.desc)}</p>
      <span class="exp">${benign ? `<span class="tag calm">Normal traffic</span>` : `<span class="tag attack">Model class ${esc(sc.expect_class)}</span>`}</span></button>`; }).join("");
  const tk = Object.keys(LAB.targets).length ? Object.keys(LAB.targets) : ["nodered", "grafana", "influxdb"];
  $("#tgtList").innerHTML = tk.map(k => `<button class="tgt" data-k="${esc(k)}" aria-pressed="false"><span class="glyph" style="color:${(APPS[k] || {}).color}">${esc((APPS[k] || {}).glyph || k[0])}</span>${esc(appName(k))}<span class="st" data-st="${esc(k)}"></span></button>`).join("");
  renderAdv(); syncLab();
}
function renderAdv() {
  const spec = [["concurrency", "Parallel workers", 1, 16, 1, "port_scan, brute_force, web_attack"], ["benign_mix_s", "Normal request every (s)", 0, 60, 1, "attacks"],
    ["port_start", "First port", 1, 65535, 1, "port_scan"], ["port_end", "Last port", 1, 65535, 1, "port_scan"], ["slow_conns", "Held connections", 1, 1000, 1, "slow_dos"]];
  $("#advGrid").innerHTML = spec.map(([k, l, mn, mx, st, f]) => `<label class="field">${esc(l)}<input type="number" data-p="${k}" min="${mn}" max="${mx}" step="${st}" placeholder="default"><span class="muted" style="font-weight:500;font-size:11px">${esc(f)}</span></label>`).join("")
    + `<label class="field">Payloads<select data-p="payload_set"><option value="">default</option><option>mixed</option><option>sqli</option><option>xss</option><option>traversal</option></select><span class="muted" style="font-weight:500;font-size:11px">web_attack</span></label>`;
}
function syncLab() {
  $$("#atkList .atk").forEach(b => { const on = LAB.selS.has(b.dataset.k); b.classList.toggle("on", on); b.setAttribute("aria-pressed", on); });
  $$("#tgtList .tgt").forEach(b => { const on = LAB.selT.has(b.dataset.k); b.classList.toggle("on", on); b.setAttribute("aria-pressed", on); });
  const n = LAB.selS.size * Math.max(1, LAB.selT.size);
  $("#atkCount").textContent = LAB.selS.size ? `${LAB.selS.size} selected` : "";
  const m = parseFloat($("#durNum").value) || 1;
  $("#durText").innerHTML = `Each attack sends traffic for exactly <b style="color:var(--text)">${m >= 1 ? `${Math.floor(m)} min${m % 1 ? " 30 s" : ""}` : "30 s"}</b>, then capture drains and stops.`;
  $("#launchBtn span").textContent = n ? `Launch ${n} job${n > 1 ? "s" : ""}` : "Launch";
  $("#launchBtn").disabled = !LAB.selS.size || !LAB.selT.size;
}
$("#atkList").addEventListener("click", e => { const b = e.target.closest(".atk"); if (!b) return; const k = b.dataset.k; LAB.selS.has(k) ? LAB.selS.delete(k) : LAB.selS.add(k); syncLab(); });
$("#tgtList").addEventListener("click", e => { const b = e.target.closest(".tgt"); if (!b) return; const k = b.dataset.k; LAB.selT.has(k) ? LAB.selT.delete(k) : LAB.selT.add(k); syncLab(); });
$("#durRange").addEventListener("input", e => { $("#durNum").value = e.target.value; syncLab(); });
$("#durNum").addEventListener("input", e => { const v = parseFloat(e.target.value); if (v >= 0.5 && v <= 10) $("#durRange").value = v; syncLab(); });
$("#launchBtn").addEventListener("click", e => busy(e.currentTarget, async () => {
  $("#labErr").textContent = "";
  const minutes = parseFloat($("#durNum").value);
  if (!(minutes >= 0.5 && minutes <= 60)) { $("#labErr").textContent = "Duration must be between 0.5 and 60 minutes"; return; }
  const params = { minutes };
  $$("#advGrid [data-p]").forEach(i => { if (i.value !== "") params[i.dataset.p] = i.tagName === "SELECT" ? i.value : Number(i.value); });
  try {
    const r = await api("/api/pipeline/run", { method: "POST", body: { scenarios: [...LAB.selS], targets: [...LAB.selT], params, auto_capture: true, auto_stop: $("#autoStop").checked } });

    if (r.launch_errors?.length) toast(r.launch_errors.map(x => x.error || x).join("; "), "bad");
    LAB.view = null; VIEW.run = null; history.replaceState(null, "", "#lab"); RUNS.page = 1; setTimeout(loadRuns, 800);
    toast(`Run #${r.no ?? ""} launched: ${r.jobs.length} job${r.jobs.length > 1 ? "s" : ""}, traffic for ${minutes} min`, "ok");
  } catch (err) { $("#labErr").textContent = err.message; toast(err.message, "bad"); }
}));

// the run shown in "Current run": the latest from the stream, or one picked from the history
const VIEW = { run: null, engs: [], at: 0 };
async function loadViewRun() {
  if (!LAB.view) return;
  try {
    VIEW.run = await api(`/api/pipeline/run-summary?run=${encodeURIComponent(LAB.view)}`);
    VIEW.engs = (await api(`/api/deception/history?page=1&size=50&run=${encodeURIComponent(VIEW.run.no ?? LAB.view)}`)).rows;
  } catch (e) { VIEW.run = null; toast(`Run ${LAB.view}: ${e.message}`, "bad"); LAB.view = null; history.replaceState(null, "", "#lab"); }
  renderMission(S.snap);
}
function renderMission(s) {
  const viewing = !!LAB.view;
  const run = viewing ? VIEW.run : s.run, box = $("#mission");
  $("#runAct").innerHTML = viewing ? `<button class="btn sm" id="backLatest">Back to the latest run</button>` : "";
  if (!run) { $("#runTitle").textContent = "Current run"; box.innerHTML = viewing ? `<div class="loading">Loading…</div>` : `<div class="empty"><b>No run yet</b>Pick attacks and targets, then launch.</div>`; $("#runSub").textContent = ""; return; }
  const L = runLive(run);
  $("#runTitle").textContent = `Run #${run.no ?? "?"}`;
  $("#runSub").innerHTML = `${L.active ? `<span class="tag caution">${esc(L.phaseLabel)}</span>` : `<span class="tag ok">Completed</span>`} &nbsp;started ${esc(new Date(run.started_at).toLocaleString())}`;
  const total = (run.minutes || 1) * 60, left = L.left;
  const frac = L.phase === "starting" ? 0 : L.phase === "running" ? Math.max(0, Math.min(1, 1 - (left ?? 0) / total)) : 1;
  const C = 2 * Math.PI * 58;
  const endT = run.finished_at || run.traffic_ends_at;
  const label = L.phase === "starting" ? `<b>${mmss(total)}</b><span>pods starting</span>` : L.phase === "running" ? `<b>${mmss(Math.max(0, left ?? 0))}</b><span>left</span>`
    : L.phase === "finishing" ? `<b>0:00</b><span>scoring</span>` : `<b>${mmss(total)}</b><span>completed</span>`;
  const ph = [["Pods started", L.phase !== "starting"], ["Traffic sent for the full time", L.phase === "finishing" || L.phase === "done"],
    ["Last windows scored", L.phase === "done"], ["Capture stopped", L.phase === "done"]];
  const nowIdx = ph.findIndex(p => !p[1]);
  const engs = viewing ? VIEW.engs : (s.deception?.engagements || []).filter(e => e.run_no != null ? e.run_no === run.no : run.started_at && e.started_at >= run.started_at.slice(0, 19));
  const jobs = run.jobs.map(j => {
    const sc = SCEN[j.scenario]?.name || j.scenario, rate = j.accuracy;
    const st = j.state || "";
    const badge = st === "failed" ? `<span class="tag attack">Failed</span>` : st === "running" ? `<span class="tag caution">Running</span>` : st === "pending" ? `<span class="tag">Starting</span>`
      : `<span class="tag ok">Done</span>`;
    return `<div class="job"><div><div class="nm">${esc(sc)} <span>→ ${esc(appName(j.target))}</span></div><div class="meta">${badge} ${num(j.answered)} requests answered${j.flows != null ? ` · ${num(j.flows)} flows scored` : ""}</div>${j.failure ? `<div class="err" style="margin-top:4px">${esc(j.failure.summary || j.failure)}</div>` : ""}</div>
      <div class="meta">${j.expect === "BENIGN" ? "expected normal" : `expected ${clsTag(j.expect)}`}</div>
      <div class="rate">${rate != null ? pct(rate, 1) : "—"}<div class="minibar"><span style="width:${rate != null ? rate * 100 : 0}%;background:${rate == null ? COL.muted : rate > .9 ? COL.ok : rate > .6 ? COL.caution : COL.attack}"></span></div><span class="muted" style="font-size:11px;font-weight:600">detected</span></div></div>`;
  }).join("");
  const t0 = run.traffic_started_at || run.started_at;
  const dec = engs.length ? `<div class="dec-timeline">${engs.map(e => { const a = secs(t0, e.started_at), r = secs(t0, e.redirected_at);
      return `<div class="dec-line">${clsTag(e.class)} <span class="muted mono">${esc(e.src_ip)}</span><span class="tag attack">detected +${a != null ? Math.max(0, a).toFixed(0) : "?"} s</span>${r != null ? `<span class="tag decoy">in decoy +${Math.max(0, r).toFixed(0)} s</span><span class="muted">${num(e.decoy_flows)} flows to the decoy</span>` : `<span class="tag">no decoy</span>`}${e.state !== "active" ? `<span class="tag">released</span>` : ""}</div>`; }).join("")}</div>`
    : `<div class="muted" style="font-size:12.5px">${L.active && s.deception?.enabled ? "No attacker engaged yet in this run." : L.active ? "Deception is off, so attackers keep hitting the real apps." : "No attacker of this run was engaged."}</div>`;
  box.innerHTML = `<div class="mission"><div class="clock"><div class="ring"><svg viewBox="0 0 132 132"><circle class="bg" cx="66" cy="66" r="58" fill="none" stroke-width="10"/><circle class="fg" cx="66" cy="66" r="58" fill="none" stroke-width="10" stroke-dasharray="${C}" stroke-dashoffset="${C * (1 - frac)}" style="stroke:${!L.active ? COL.ok : COL.attack}"/></svg><div class="lbl"><div>${label}</div></div></div>
    <div class="phases">${ph.map((p, i) => `<div class="phase ${p[1] ? "done" : i === nowIdx ? "now" : ""}"><span class="o"></span>${esc(p[0])}</div>`).join("")}<div class="muted" style="font-size:12px;margin-top:2px">${esc(run.minutes ? `${run.minutes} min · ${run.jobs.length} job${run.jobs.length > 1 ? "s" : ""}` : `${run.jobs.length} job(s)`)}${!L.active && endT ? ` · finished ${esc(clock(endT))}` : ""}</div></div></div>
    <div><div class="section-label" style="margin-top:0">Jobs</div><div class="jobs">${jobs}</div></div>
    <div><div class="section-label" style="margin-top:0">Deception</div>${dec}</div></div>`;
}
document.addEventListener("click", e => { if (e.target.closest("#backLatest")) { LAB.view = null; VIEW.run = null; history.replaceState(null, "", "#lab"); renderMission(S.snap); loadRuns(); } });
const RUNS = { page: 1 };
async function loadRuns() {
  try {
    const d = await api(`/api/pipeline/runs?page=${RUNS.page}&size=10`);
    const live = S.snap.run;
    $("#runsT").innerHTML = `<thead><tr><th>Run</th><th>Started</th><th>Attacks</th><th>Targets</th><th class="num">Duration</th><th class="num">Detected</th><th class="num">Engaged</th><th>Status</th></tr></thead><tbody>${d.rows.map(r => {
      const isLive = live && live.id === r.id && runLive(live).active;
      return `<tr class="click ${String(LAB.view) === String(r.no) ? "sel" : ""}" data-run="${r.no}"><td><b>#${r.no}</b></td><td class="muted">${esc(new Date(r.started_at).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }))}</td>
        <td>${esc(r.scenarios.map(x => SCEN[x]?.name || x).join(", "))}</td><td>${esc(r.targets.map(appName).join(", "))}</td><td class="num">${r.minutes ? `${r.minutes} min` : "—"}</td>
        <td class="num">${r.detection_rate != null ? `<b style="color:${r.detection_rate > .9 ? "#6EDCA2" : r.detection_rate > .6 ? "#F6CD6B" : "#FF9090"}">${pct(r.detection_rate, 1)}</b>` : "—"}</td><td class="num">${num(r.engagements)}</td>
        <td>${isLive ? `<span class="tag caution">Running</span>` : r.launch_errors && !r.jobs.length ? `<span class="tag attack">Failed</span>` : `<span class="tag ok">Completed</span>`}</td></tr>`; }).join("")
      || `<tr><td colspan="8"><div class="empty"><b>No runs yet</b>Launched runs appear here with a number.</div></td></tr>`}</tbody>`;
    $("#runsPager").innerHTML = pagerHTML(d.page, d.pages, d.total, d.total === 1 ? "run" : "runs");
  } catch (e) { $("#runsT").innerHTML = `<tr><td class="err">${esc(e.message)}</td></tr>`; }
}
onPager($("#runsPager"), p => { RUNS.page = p; loadRuns(); });
$("#runsT").addEventListener("click", e => { const tr = e.target.closest("tr[data-run]"); if (tr) openRun(tr.dataset.run); });
$("#runFind").addEventListener("submit", e => { e.preventDefault(); const v = $("#runFindIn").value.trim().replace(/^#/, ""); if (v) openRun(v); });
function openRun(no) { LAB.view = String(no); VIEW.run = null; history.replaceState(null, "", `#lab/${no}`); renderMission(S.snap); loadViewRun(); loadRuns(); $("#mission").scrollIntoView({ behavior: REDUCED ? "auto" : "smooth", block: "center" }); }
async function loadHeat() {
  try {
    const d = await api("/api/trafficlab/detection-matrix");
    const cells = d.cells || [];
    if (!cells.length) { $("#heat").innerHTML = `<div class="empty"><b>No attack runs scored yet</b>Results appear here after the first run.</div>`; return; }
    const sc = [...new Set(cells.map(c => c.scenario))], tg = [...new Set(cells.map(c => c.target))].sort();
    const color = r => r == null ? COL.panel2 : r > .9 ? `rgba(52,199,123,${.18 + r * .5})` : r > .6 ? `rgba(240,180,41,${.25 + r * .4})` : `rgba(255,93,93,${.25 + (1 - r) * .4})`;
    $("#heat").innerHTML = `<div class="heat" style="grid-template-columns:120px repeat(${tg.length},minmax(0,1fr))"><span></span>${tg.map(t => `<span class="hh">${esc(appName(t))}</span>`).join("")}
      ${sc.map(s => `<span class="hr">${esc(SCEN[s]?.name || s)}</span>${tg.map(t => { const c = cells.find(x => x.scenario === s && x.target === t);
        return c ? `<div class="hc" style="background:${color(c.detection_rate)}" title="${num(c.detected)} of ${num(c.flows)} flows as ${esc(c.expect_class)} over ${c.runs} run(s)">${pct(c.detection_rate, 1)}<small>${num(c.flows)} flows</small></div>` : `<div class="hc" style="background:var(--panel-2);color:var(--muted)">—</div>`; }).join("")}`).join("")}</div>`;
  } catch (e) { $("#heat").innerHTML = `<div class="err">${esc(e.message)}</div>`; }
}
async function loadRetrain() {
  try { const r = await api("/api/model/retrain-lab"); const st = r.state;
    $("#rtState").textContent = st === "running" ? "Retraining…" : st === "done" ? `Last retrain ${ago(r.finished_at)}` : st === "failed" ? "Last retrain failed" : "";
    $("#rtBtn").disabled = st === "running";
  } catch { /* optional */ }
}
$("#rtBtn").addEventListener("click", e => busy(e.currentTarget, async () => {
  try { await api("/api/model/retrain-lab", { method: "POST", body: {} }); toast("Retraining started. The new model goes live only if it detects better.", "ok"); loadRetrain(); }
  catch (err) { toast(err.message, "bad"); }
}));
const labPoll = poller(() => { loadHeat(); loadRuns(); loadRetrain(); if (LAB.view && VIEW.run && runLive(VIEW.run).active) loadViewRun(); }, 6000);
pages.lab = {
  enter() { if (!Object.keys(LAB.scenarios).length) loadLab(); labPoll.start(); if (LAB.view) loadViewRun(); },
  leave() { labPoll.stop(); },
  live(s) { renderMission(s); },
};
// the countdown needs a 1 s tick even when the stream is idle
setInterval(() => { if (S.page === "lab" && (S.snap.run || VIEW.run)) renderMission(S.snap); if (S.snap.run) renderChrome(S.snap); }, 1000);

// ================================================================ DETECTIONS
const DET = { mal: "true", cls: "", seen: new Set(), first: true, page: 1, bpage: 1, bursts: [] };
async function loadFlows() {
  const q = new URLSearchParams({ session: "all", page: DET.page, page_size: 25 });
  if (DET.mal) q.set("malicious", DET.mal); if (DET.cls) q.set("predicted_class", DET.cls);
  try {
    const d = await api("/api/live/flows?" + q);
    $("#flSub").textContent = DET.page === 1 ? "Newest first, updates live" : `Page ${DET.page}: paused while you look at older flows`;
    $("#flPager").innerHTML = pagerHTML(d.page || DET.page, d.pages || 1, d.total, "flows");
    const rows = d.rows || [];
    $("#flT").innerHTML = `<thead><tr><th>Time</th><th>Source</th><th>Destination</th><th>Class</th><th class="num">Confidence</th><th class="num">Packets</th><th>Pod</th></tr></thead><tbody>${rows.map(r => {
      const fresh = !DET.first && !DET.seen.has(r.id); DET.seen.add(r.id);
      return `<tr class="${r.is_malicious ? "mal" : ""} ${fresh ? "new" : ""}"><td class="muted">${esc(clock(r.detected_at))}</td><td class="mono">${esc(r.src_ip)}:${esc(r.src_port)}</td><td class="mono">${esc(r.dst_ip)}:${esc(r.dst_port)}</td>
        <td>${clsTag(r.predicted_class)}</td><td class="num">${pct(r.confidence)}</td><td class="num">${num(r.packets)}</td><td class="mono muted" style="max-width:260px;overflow:hidden;text-overflow:ellipsis">${esc(r.lab_job || r.src_pod || "")}</td></tr>`; }).join("")
      || `<tr><td colspan="7"><div class="empty"><b>Nothing here yet</b>Flows appear once capture scores traffic.</div></td></tr>`}</tbody>`;
    DET.first = false; if (DET.seen.size > 3000) DET.seen = new Set([...DET.seen].slice(-1000));
  } catch (e) { $("#flT").innerHTML = `<tr><td class="err">${esc(e.message)}</td></tr>`; }
}
function renderClsChips(s) {
  const by = s.metrics?.flows_by_class || {};
  const keys = Object.keys(by).filter(k => DET.mal === "false" ? k === "BENIGN" : DET.mal === "true" ? k !== "BENIGN" : true);
  $("#flCls").innerHTML = `<button class="fchip ${DET.cls ? "" : "on"}" data-c="">All classes</button>` + keys.map(k => `<button class="fchip ${DET.cls === k ? "on" : ""}" data-c="${esc(k)}">${clsTag(k)} <b>${num(by[k])}</b></button>`).join("");
}
onPager($("#flPager"), p => { DET.page = p; DET.first = true; loadFlows(); });
$("#flCls").addEventListener("click", e => { const b = e.target.closest(".fchip"); if (!b) return; DET.cls = b.dataset.c; DET.first = true; DET.page = 1; renderClsChips(S.snap); loadFlows(); });
$("#flMal").addEventListener("click", e => { const b = e.target.closest("button"); if (!b) return; $$("#flMal button").forEach(x => x.classList.toggle("on", x === b)); DET.mal = b.dataset.v; DET.cls = ""; DET.first = true; DET.page = 1; renderClsChips(S.snap); loadFlows(); });
async function loadBursts() {
  try {
    if (DET.bpage === 1 || !DET.bursts.length) DET.bursts = await api("/api/live/bursts?limit=1000");
    const rows = pageOf(DET.bursts, DET.bpage, 12);
    $("#buPager").innerHTML = pagerHTML(DET.bpage, pagesOf(DET.bursts.length, 12), DET.bursts.length, "alerts");
    $("#buT").innerHTML = `<thead><tr><th>Time</th><th>Kind</th><th>Source</th><th>Destination</th><th class="num">Flows</th><th class="num">Rate</th><th>Model says</th></tr></thead><tbody>${rows.map(b => {
      let ml = ""; try { ml = Object.entries(JSON.parse(b.ml_classes || "{}")).map(([c, n]) => `${clsTag(c)} ${num(n)}`).join(" "); } catch { }
      return `<tr><td class="muted">${esc(clock(b.detected_at))}</td><td>${b.alert_type === "port_sweep" ? `<span class="tag caution">Port sweep</span>` : `<span class="tag caution">Flow burst</span>`}</td><td class="mono">${esc(b.src_ip)}</td><td class="mono">${esc(b.dst_ip)}${b.dst_port ? ":" + esc(b.dst_port) : ""}</td><td class="num">${num(b.flows)}</td><td class="num">${(b.rate_per_s || 0).toFixed(1)}/s</td><td>${ml || '<span class="muted">normal</span>'}</td></tr>`; }).join("")
      || `<tr><td colspan="7"><div class="empty">No behaviour alerts</div></td></tr>`}</tbody>`;
  } catch (e) { $("#buT").innerHTML = `<tr><td class="err">${esc(e.message)}</td></tr>`; }
}
onPager($("#buPager"), p => { DET.bpage = p; loadBursts(); });
// older pages stay put; only the first page follows new data
const detPoll = poller(() => { if (DET.page === 1) loadFlows(); if (DET.bpage === 1) loadBursts(); }, 2500);
pages.detect = { enter() { DET.first = true; renderClsChips(S.snap); detPoll.start(); }, leave() { detPoll.stop(); }, live(s) { if (!$("#flCls").children.length) renderClsChips(s); } };

// ================================================================ DECEPTION
let polCache = null;
async function loadPolicy() { try { polCache = await api("/api/deception/detection-policy"); $("#sevSel").value = polCache.engage_severity === "high" ? "high" : "medium"; } catch { } }
$("#armSw").addEventListener("change", async e => {
  const on = e.target.checked; e.target.disabled = true;
  try { await api(`/api/deception/${on ? "enable" : "disable"}`, { method: "POST" }); toast(on ? "Automatic deception armed" : "Automatic deception turned off", "ok"); }
  catch (err) { e.target.checked = !on; toast(err.message, "bad"); } finally { e.target.disabled = false; }
});
$("#sevSel").addEventListener("change", async e => {
  try { await api("/api/deception/detection-policy", { method: "PUT", body: { engage_severity: e.target.value } }); toast(`Deception now engages at ${e.target.value} confidence`, "ok"); }
  catch (err) { toast(err.message, "bad"); loadPolicy(); }
});
$("#cmdBtn").addEventListener("click", e => { const box = $("#cmdBox"); box.hidden = !box.hidden; e.currentTarget.setAttribute("aria-expanded", String(!box.hidden)); if (!box.hidden) renderCmds(S.snap); });
function renderCmds(s) {
  const e = (s.deception?.engagements || [])[0];
  const pod = e?.attacker_pod || "<attacker-pod>", decoy = e?.decoy || "<decoy>";
  const cmds = [["Decoy pods and the node they run on", "kubectl get pods -n ids-deception -o wide -l app.kubernetes.io/component=decoy"],
    ["The redirect the controller pushed to the attacker", `kubectl logs -n ids-traffic ${pod} | grep '"redirected"'`],
    ["What the attacker sent to the decoy", `kubectl logs -n ids-deception deploy/${decoy} --tail=20`],
    ["Attack Jobs of the traffic lab", "kubectl get jobs -n ids-traffic -l app=traffic-lab"]];
  $("#cmdBox").innerHTML = cmds.map(([t, c]) => `<div style="margin-bottom:10px"><div class="muted" style="font-size:12.5px;margin-bottom:5px;font-weight:600">${esc(t)}</div><div class="cmd">${esc(c)}<button class="btn sm cp" data-copy="${esc(c)}">Copy</button></div></div>`).join("");
}
$("#cmdBox").addEventListener("click", e => { const b = e.target.closest("[data-copy]"); if (!b) return; navigator.clipboard?.writeText(b.dataset.copy).then(() => { b.textContent = "Copied"; setTimeout(() => b.textContent = "Copy", 1200); }); });
const arrow = cls => `<svg class="arr ${cls}" viewBox="0 0 26 14"><path d="M1 7h22M18 2l5 5-5 5"/></svg>`;
const ENG = { page: 1, rows: [], total: 0, pages: 1 };
async function loadEngs() {
  try { const d = await api(`/api/deception/history?page=${ENG.page}&size=6`); Object.assign(ENG, { rows: d.rows, total: d.total, pages: d.pages }); }
  catch (e) { $("#engs").innerHTML = `<div class="err">${esc(e.message)}</div>`; return; }
  renderEngs({ engagements: ENG.rows, enabled: S.snap.deception?.enabled });
  $("#engPager").innerHTML = pagerHTML(ENG.page, ENG.pages, ENG.total, ENG.total === 1 ? "engagement" : "engagements");
}
onPager($("#engPager"), p => { ENG.page = p; loadEngs(); });
function renderEngs(d) {
  const engs = d.engagements;
  if (!engs.length) { $("#engs").innerHTML = `<div class="empty" style="grid-column:1/-1"><b>No engagements yet</b>${d.enabled ? "Launch an attack: the controller deploys a decoy and diverts the attacker within seconds." : "Turn on automatic deception, then launch an attack."}</div>`; return; }
  $("#engs").innerHTML = engs.map(e => {
    const ready = secs(e.started_at, e.decoy_ready_at), red = secs(e.started_at, e.redirected_at);
    const t = (v, l) => `<div><b>${v == null ? "—" : `+${Math.max(0, v).toFixed(1)} s`}</b><span>${l}</span></div>`;
    const det = `<div><b>${esc(clock(e.started_at))}</b><span>detected</span></div>`;
    return `<div class="eng ${e.state === "active" ? "active" : ""}"><div class="hd">${clsTag(e.class)}<b>#${e.id}</b>${e.run_no ? `<a href="#lab/${e.run_no}" class="tag" title="Open the run this attacker came from">run #${e.run_no}</a>` : ""}<span class="muted">${esc(ago(e.started_at))}</span>
        <span class="act">${e.state !== "active" ? `<span class="tag">Released</span>` : e.redirected_at ? `<span class="tag decoy">Diverted</span>` : `<span class="tag caution">Engaged</span>`}<button class="btn sm" data-replay="${e.id}">View flow</button></span></div>
      <div class="path"><div class="pn a"><b>${esc(e.attacker_pod || e.src_ip)}</b><span class="mono">${esc(e.src_ip)}</span></div>${arrow("x")}
        <div class="pn"><b>${esc(appName(e.target))}</b><span class="mono">${esc(e.target_pod || "")}</span></div>${arrow(e.redirected_at ? "v" : "x")}
        <div class="pn d"><b>${esc(e.decoy || "decoy starting")}</b><span>${num(e.decoy_flows)} flows received</span></div></div>
      <div class="times">${det}${t(ready, "decoy ready")}${t(red, e.pushed ? "diverted (instant push)" : "diverted")}</div></div>`;
  }).join("");
}
$("#engs").addEventListener("click", e => { const b = e.target.closest("[data-replay]"); if (b) openReplay(+b.dataset.replay); });
const NE = { page: 1 };
onPager($("#nePager"), p => { NE.page = p; loadNotEngaged(); });
async function loadNotEngaged() {
  try {
    const all = await api("/api/deception/not-engaged?minutes=60");
    NE.page = Math.min(NE.page, pagesOf(all.length, 8)); const rows = pageOf(all, NE.page, 8);
    $("#nePager").innerHTML = pagerHTML(NE.page, pagesOf(all.length, 8), all.length, "sources");
    $("#neT").innerHTML = `<thead><tr><th>Source</th><th>Class</th><th class="num">Flows</th><th>Why not</th></tr></thead><tbody>${rows.map(r => `<tr><td class="mono">${esc(r.src_ip)}</td><td>${clsTag(r.attack_class || r.class)}</td><td class="num">${num(r.max_flows)}</td><td class="t2" style="white-space:normal;min-width:260px;font-size:12.5px">${esc(r.category_label || r.reason || "")}</td></tr>`).join("")
      || `<tr><td colspan="4"><div class="empty">Every detected attacker was engaged</div></td></tr>`}</tbody>`;
  } catch (e) { $("#neT").innerHTML = `<tr><td class="err">${esc(e.message)}</td></tr>`; }
}
const decPoll = poller(() => { loadNotEngaged(); if (ENG.page === 1) loadEngs(); }, 3000);
pages.deception = {
  enter() { loadPolicy(); decPoll.start(); },
  leave() { decPoll.stop(); },
  live(s) {
    const d = s.deception; if (!d) return;
    const sw = $("#armSw"); if (!sw.disabled) sw.checked = d.enabled;
    $("#armState").textContent = d.enabled ? "Armed" : "Off"; $("#armState").style.color = d.enabled ? COL.decoy : COL.muted;
    const act = d.engagements.filter(e => e.state === "active").length;
    $("#armWhy").textContent = d.enabled ? (act ? `${act} attacker${act > 1 ? "s" : ""} in decoys right now` : "Watching every scored window") : "Detections are logged but attackers are not diverted";
    $("#decoyPods").innerHTML = d.decoys.length ? `<div class="pods">${d.decoys.map(p => `<span class="pod ${p.ready ? "running" : "pending"}"><i></i><span class="mono">${esc(p.pod)}</span><span class="muted mono">${esc(p.ip || "")}</span></span>`).join("")}</div>`
      : `<div class="empty">No decoy pods. One is created per engaged attacker and removed 2 minutes after it goes quiet.</div>`;
    if (!$("#cmdBox").hidden) renderCmds(s);
  },
};
// ---- replay dialog
const RP = { data: null, t: 0, playing: true, raf: null, last: 0 };
async function openReplay(id) {
  const dlg = $("#replayDlg"); $("#rpTitle").textContent = `Engagement #${id}`; $("#rpSub").textContent = "Loading…"; dlg.showModal();
  try { RP.data = await api(`/api/deception/engagements/${id}/replay?frames=40`); } catch (e) { $("#rpSub").textContent = e.message; return; }
  const d = RP.data; $("#rpSub").textContent = `${d.attack_class} from ${d.src_ip} · ${num(d.flows)} flows: ${num(d.to_target)} hit the app, ${num(d.to_decoy)} went to the decoy`;
  RP.t = 0; RP.playing = !REDUCED; $("#rpPlay").textContent = RP.playing ? "Pause" : "Play"; RP.last = performance.now(); cancelAnimationFrame(RP.raf); RP.raf = requestAnimationFrame(rpTick);
}
function rpTick(now) {
  const dt = (now - RP.last) / 1000; RP.last = now;
  if (RP.playing && RP.data) { RP.t = Math.min(1, RP.t + dt / 10); if (RP.t >= 1) { RP.playing = false; $("#rpPlay").textContent = "Replay"; } }
  $("#rpPos").value = RP.t * 1000; drawReplay(); if ($("#replayDlg").open) RP.raf = requestAnimationFrame(rpTick);
}
function drawReplay() {
  const d = RP.data; if (!d) return; const cv = $("#rpCv"); const { ctx, w, h } = dpr(cv); ctx.clearRect(0, 0, w, h);
  const fr = d.frames || []; if (!fr.length) return;
  const per = fr.map(f => { let tgt = 0, dec = 0; (f.edges || []).forEach(e => { if (e.redirect) dec += e.flows; else tgt += e.malicious || 0; }); return { o: f.offset_s, tgt, dec }; });
  // frames hold cumulative counts: show per-step increments
  const inc = per.map((p, i) => ({ o: p.o, tgt: Math.max(0, p.tgt - (i ? per[i - 1].tgt : 0)), dec: Math.max(0, p.dec - (i ? per[i - 1].dec : 0)) }));
  const max = Math.max(1, ...inc.map(p => Math.max(p.tgt, p.dec)));
  const L = 40, R = 12, T = 30, B = 28, pw = w - L - R, ph = h - T - B, span = d.span_s || 1, X = o => L + (o / span) * pw;
  const upto = RP.t * span; $("#rpT").textContent = `${upto.toFixed(0)} s`;
  ctx.strokeStyle = COL.line; ctx.beginPath(); ctx.moveTo(L, T + ph); ctx.lineTo(w - R, T + ph); ctx.stroke();
  const bw = Math.max(3, pw / inc.length * 0.36);
  inc.forEach(p => { if (p.o > upto) return; const x = X(p.o);
    const h1 = (p.tgt / max) * ph, h2 = (p.dec / max) * ph;
    ctx.fillStyle = COL.attack; rr(ctx, x - bw - 1, T + ph - h1, bw, h1, 3); ctx.fill();
    ctx.fillStyle = COL.decoy; rr(ctx, x + 1, T + ph - h2, bw, h2, 3); ctx.fill(); });
  const marks = (d.events || []).filter(ev => ev.offset_s != null && ev.offset_s <= span).map(ev => [ev.label || ev.kind, ev.offset_s]);
  ctx.font = "600 11px Manrope"; ctx.textAlign = "left";
  marks.filter(m => m[1] != null).forEach(([l, o]) => { const x = X(o); ctx.strokeStyle = o <= upto ? COL.decoy : "rgba(167,139,250,.3)"; ctx.setLineDash([4, 4]); ctx.beginPath(); ctx.moveTo(x, T - 14); ctx.lineTo(x, T + ph); ctx.stroke(); ctx.setLineDash([]); ctx.fillStyle = o <= upto ? COL.text2 : COL.muted; ctx.fillText(l, x + 4, T - 6); });
  const x = X(upto); ctx.strokeStyle = COL.text; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.moveTo(x, T); ctx.lineTo(x, T + ph); ctx.stroke(); ctx.lineWidth = 1;
  ctx.fillStyle = COL.muted; ctx.textAlign = "center"; [0, .5, 1].forEach(k => ctx.fillText(`${Math.round(span * k)} s`, L + pw * k, h - 8));
}
$("#rpPlay").addEventListener("click", () => { if (RP.t >= 1) RP.t = 0; RP.playing = !RP.playing; $("#rpPlay").textContent = RP.playing ? "Pause" : "Play"; });
$("#rpPos").addEventListener("input", e => { RP.t = e.target.value / 1000; RP.playing = false; $("#rpPlay").textContent = "Play"; });
$("#rpClose").addEventListener("click", () => $("#replayDlg").close());

// ================================================================ WINDOW
const WIN = { hist: [], view: null, drag: null, hover: null };
const RULE_COL = { R0_backlog: COL.caution, R1_threat: COL.attack, R2_high_rate: COL.calm, R3_calm: COL.ok, R4_hold: COL.muted };
async function loadWindow() {
  try {
    const [st, hist] = await Promise.all([api("/api/window/status"), api("/api/window/history?limit=1500")]);
    const ld = st.last_decision || {};
    $("#wNow").textContent = st.current_window_s ?? "—";
    $("#wWhy").textContent = st.running ? (ld.reason || "").replace(/win_\S+?\.pcap/g, "the last window").replace(/\(s\)/g, "s") : "Capture is off. The window adapts while an attack run is captured.";
    $("#wPps").innerHTML = ld.evidence?.pps != null ? `${ld.evidence.pps.toFixed(0)}<small>pkt/s</small>` : "—";
    WIN.hist = hist.slice().reverse().map(r => ({ t: new Date(r.created_at).getTime(), v: r.next_s, rule: r.rule, reason: r.reason, threat: r.evidence?.threat }));
    $("#wChg").textContent = num(hist.filter(r => r.changed).length);
    const pol = st.policy || {};
    $("#wRules").innerHTML = (pol.rules || []).map(r => `<div style="display:grid;grid-template-columns:140px 1fr;gap:14px;padding:10px 0;border-bottom:1px solid var(--line)"><div><span class="tag" style="background:${(RULE_COL[r.id] || COL.muted)}22;color:${RULE_COL[r.id] || COL.text2}">${esc(r.id.replace(/^R\d_/, "").replace(/_/g, " "))}</span></div><div><div style="font-size:13px"><span class="muted">When</span> ${esc(r.when)} <span class="muted">→</span> ${esc(r.then)}</div><div class="muted" style="font-size:12px;margin-top:2px">${esc(r.why || "")}</div></div></div>`).join("")
      + `<div class="muted" style="font-size:12.5px;margin-top:10px">Sizes ${esc((pol.sizes || []).join(", "))} s · start at ${esc(pol.initial_seconds)} s · threat window ${esc(pol.threat_seconds)} s</div>`;
    drawWin();
  } catch (e) { $("#wWhy").textContent = e.message; }
}
function drawWin() {
  const cv = $("#winCv"); const { ctx, w, h } = dpr(cv); ctx.clearRect(0, 0, w, h);
  const pts = WIN.hist; if (!pts.length) { ctx.fillStyle = COL.muted; ctx.font = "600 13px Manrope"; ctx.textAlign = "center"; ctx.fillText("No windows yet. Run an attack to see the window adapt.", w / 2, h / 2); return; }
  const tmin = pts[0].t, tmax = Math.max(pts[pts.length - 1].t, tmin + 1000);
  const v = WIN.view || [tmin, tmax];
  const L = 40, R = 12, T = 12, B = 26, pw = w - L - R, ph = h - T - B;
  const X = t => L + ((t - v[0]) / (v[1] - v[0])) * pw, Y = s => T + ph - (s / 11) * ph;
  ctx.font = "500 11px Manrope"; ctx.fillStyle = COL.muted; ctx.strokeStyle = COL.line;
  [1, 3, 5, 10].forEach(s => { ctx.beginPath(); ctx.moveTo(L, Y(s)); ctx.lineTo(w - R, Y(s)); ctx.stroke(); ctx.textAlign = "right"; ctx.fillText(s + " s", L - 6, Y(s) + 4); });
  ctx.save(); ctx.beginPath(); ctx.rect(L, 0, pw, h); ctx.clip();
  pts.forEach((p, i) => { if (p.threat) { const x0 = X(p.t), x1 = X(pts[i + 1]?.t ?? p.t + 3000); ctx.fillStyle = "rgba(255,93,93,.09)"; ctx.fillRect(x0, T, Math.max(2, x1 - x0), ph); } });
  ctx.beginPath(); pts.forEach((p, i) => { const x = X(p.t), y = Y(p.v); if (!i) ctx.moveTo(x, y); else { ctx.lineTo(x, Y(pts[i - 1].v)); ctx.lineTo(x, y); } });
  ctx.strokeStyle = COL.decoy; ctx.lineWidth = 2; ctx.stroke(); ctx.lineWidth = 1;
  pts.forEach((p, i) => { if (i && p.v !== pts[i - 1].v) { ctx.beginPath(); ctx.arc(X(p.t), Y(p.v), 4, 0, 7); ctx.fillStyle = RULE_COL[p.rule] || COL.text; ctx.fill(); } });
  if (WIN.hover != null) { const p = pts[WIN.hover]; ctx.strokeStyle = "rgba(228,232,241,.4)"; ctx.setLineDash([3, 4]); ctx.beginPath(); ctx.moveTo(X(p.t), T); ctx.lineTo(X(p.t), T + ph); ctx.stroke(); ctx.setLineDash([]); }
  ctx.restore();
  ctx.fillStyle = COL.muted; ctx.textAlign = "center"; [0, .5, 1].forEach(k => ctx.fillText(new Date(v[0] + (v[1] - v[0]) * k).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }), L + pw * k, h - 7));
}
(() => {
  const cv = $("#winCv"), tip = $("#winTip");
  const span = () => { const p = WIN.hist; return p.length ? [p[0].t, Math.max(p[p.length - 1].t, p[0].t + 1000)] : null; };
  timeGestures(cv, () => WIN.view || span(), v => { const f = span(); if (!f) return; const w = v[1] - v[0];
      let a = Math.max(f[0] - w * .05, Math.min(v[0], f[1] - w * .95)); WIN.view = w >= f[1] - f[0] ? null : [a, a + w]; drawWin(); },
    () => { const f = span(); return { min: 5000, max: f ? f[1] - f[0] : 1 }; }, () => { WIN.view = null; drawWin(); });
  cv.addEventListener("pointermove", e => {
    if (!WIN.hist.length || e.buttons) return; const r = cv.getBoundingClientRect(), v = WIN.view || span(), pw = r.width - 52;
    const t = v[0] + ((e.clientX - r.left - 40) / pw) * (v[1] - v[0]);
    let i = WIN.hist.findIndex(p => p.t > t) - 1; if (i < 0) i = t > v[0] ? WIN.hist.length - 1 : 0; WIN.hover = i; drawWin();
    const p = WIN.hist[i]; tip.innerHTML = `<b>${p.v} s</b> · ${esc(new Date(p.t).toLocaleTimeString())}<br><span class="muted">${esc((p.reason || "").replace(/win_\S+?\.pcap/g, "the last window").slice(0, 100))}</span>`;
    tip.style.left = Math.min(r.width - 260, Math.max(0, e.clientX - r.left + 12)) + "px"; tip.classList.add("on");
  });
  cv.addEventListener("pointerleave", () => { WIN.hover = null; tip.classList.remove("on"); drawWin(); });
  new ResizeObserver(drawWin).observe(cv.parentElement);
})();
const winPoll = poller(loadWindow, 4000);
pages.window = { enter() { winPoll.start(); }, leave() { winPoll.stop(); } };

// ================================================================ CLUSTER
async function loadApps() {
  try {
    const d = await api("/api/targets/access");
    $("#appsSub").textContent = d.connected ? "Reachable on this machine through port-forwards" : (d.error || "Cluster not reachable");
    (d.apps || []).forEach(a => { if (a.url) APP_URLS[a.key] = a.url; });
    $$("#tgtList .st").forEach(el => { const a = (d.apps || []).find(x => x.key === el.dataset.st); el.className = "st " + (a ? (a.state === "running" ? "ok" : "bad") : ""); });
    $("#apps").innerHTML = (d.apps || []).map(a => { const A = APPS[a.key] || { name: a.key, glyph: a.key[0], color: COL.calm }, p = (a.pods || [])[0] || {}, tr = a.traffic || {};
      const ok = a.state === "running";
      return `<div class="app"><div class="top2"><div class="logo" style="background:${A.color}">${esc(A.glyph)}</div><div style="min-width:0"><h3>${esc(A.name)}</h3><span class="tag ${ok ? "ok" : "attack"}">${ok ? "Running" : esc(a.state || "down")}</span></div>
        <div style="margin-left:auto"><button class="btn sm ${a.reachable ? "violet" : ""}" data-open="${esc(a.key)}" ${a.url ? "" : "disabled"}>Open</button></div></div>
        <dl class="kv"><dt>Address</dt><dd class="mono">${esc(a.url || "—")}</dd><dt>Pod</dt><dd class="mono" title="${esc(p.name || "")}">${esc(p.name || "—")}</dd><dt>Pod IP</dt><dd class="mono">${esc(p.ip || "—")}</dd>
        <dt>Flows (15 min)</dt><dd>${num(tr.flows)}${tr.malicious ? ` · <span style="color:#FF9090">${num(tr.malicious)} attack</span>` : ""}</dd><dt>Requests answered</dt><dd>${num(tr.answered)}</dd></dl>
        ${a.forward_error ? `<div class="err">${esc(a.forward_error)}</div>` : ""}</div>`; }).join("") || `<div class="empty">No lab apps found</div>`;
  } catch (e) { $("#apps").innerHTML = `<div class="err">${esc(e.message)}</div>`; }
}
$("#apps").addEventListener("click", e => { const b = e.target.closest("[data-open]"); if (b) openApp(b.dataset.open); });
$("#tgStart").addEventListener("click", e => busy(e.currentTarget, async () => {
  try { await api("/api/targets/start", { method: "POST" }); toast("Starting the target apps and their local addresses…", "ok"); setTimeout(loadApps, 4000); } catch (err) { toast(err.message, "bad"); }
}));
async function loadPods() {
  try {
    const d = await api("/api/kubernetes/status");
    $("#nodeSub").textContent = (d.nodes || []).map(n => `${n.name} · ${n.version} · ${n.cpu_capacity} CPU · ${Math.round((n.memory_capacity_mb || 0) / 1024)} GB`).join("   ");
    const label = { "target-apps": "Lab apps", "ids-traffic": "Traffic generators", "ids-deception": "Decoys" };
    $("#podsBox").innerHTML = Object.entries(d.namespaces || {}).map(([ns, v]) => `<div class="nsrow"><h4>${esc(label[ns] || ns)} <span class="muted mono" style="font-weight:500">${esc(ns)}</span></h4><div class="pods">${(v.pods || []).map(p => `<span class="pod ${esc(p.state === "succeeded" ? "" : p.state)}" title="${esc(p.phase)}"><i></i><span class="mono">${esc(p.name)}</span><span class="muted mono">${esc(p.ip || "")}</span></span>`).join("") || '<span class="muted">no pods</span>'}</div></div>`).join("");
  } catch (e) { $("#podsBox").innerHTML = `<div class="err">${esc(e.message)}</div>`; }
}
const cluPoll = poller(() => { loadApps(); loadPods(); }, 5000);
pages.cluster = { enter() { cluPoll.start(); }, leave() { cluPoll.stop(); } };

// ================================================================ MODEL
async function loadModel() {
  try {
    const d = await api("/api/model"), m = d.models[d.best_model] || Object.values(d.models)[0];
    $("#mdName").textContent = `${d.name} · ${d.best_model}`; $("#mdSrc").textContent = `${num(d.n_features)} flow features · ${num(d.train_samples)} training flows · ${num(d.test_samples)} test flows`;
    const k = [["Accuracy", m.accuracy], ["Macro F1", m.macro_f1], ["Attacks caught", m.attack_detection_rate], ["False alarms", m.false_alarm_rate]];
    $("#mdKpis").innerHTML = k.map(([l, v]) => `<div class="stat"><div class="k">${esc(l)}</div><div class="v">${pct(v, 1)}</div></div>`).join("");
    const pc = m.per_class || {};
    $("#mdF1").innerHTML = Object.entries(pc).map(([c, v]) => `<div class="row">${clsTag(c)}<div class="mix"><div class="track"><span style="width:${v.f1 * 100}%;background:${clsColor(c)}"></span></div></div><b style="text-align:right">${(v.f1).toFixed(2)}</b></div>`).join("");
    const cm = m.confusion_matrix, cls = d.classes;
    if (cm) { const rowMax = cm.map(r => Math.max(1, r.reduce((a, b) => a + b, 0)));
      $("#mdCm").innerHTML = `<div class="cm" style="grid-template-columns:96px repeat(${cls.length},minmax(0,1fr))"><span></span>${cls.map(c => `<span class="h">${esc(c)}</span>`).join("")}${cm.map((r, i) => `<span class="r">${esc(cls[i])}</span>${r.map((v, j) => { const f = v / rowMax[i];
        return `<span class="c" title="${num(v)} ${esc(cls[i])} flows predicted ${esc(cls[j])}" style="background:${i === j ? `rgba(52,199,123,${.12 + f * .7})` : v ? `rgba(255,93,93,${.15 + f * .7})` : "var(--panel-2)"};color:${v ? COL.text : COL.muted}">${num(v)}</span>`; }).join("")}`).join("")}</div>`; }
  } catch (e) { $("#mdKpis").innerHTML = `<div class="err">${esc(e.message)}</div>`; }
}
pages.model = { enter() { loadModel(); } };

// ================================================================ SYSTEM
let logLv = "";
const LOGS = { page: 1, rows: [] };
onPager($("#logPager"), p => { LOGS.page = p; loadLogs(); });
async function loadLogs() {
  try {
    if (LOGS.page === 1 || !LOGS.rows.length) LOGS.rows = (await api(`/api/system/logs?limit=1000${logLv ? "&level=" + logLv : ""}`)).records || [];
    $("#logPager").innerHTML = pagerHTML(LOGS.page, pagesOf(LOGS.rows.length, 40), LOGS.rows.length, "log lines");
    $("#logs").innerHTML = pageOf(LOGS.rows, LOGS.page, 40).map(r => `<div class="l"><span class="muted">${esc(String(r.ts).slice(11, 19))}</span><span class="lv-${esc(r.level)}">${esc(r.level)}</span><span class="m">${esc(r.component)} · ${esc(r.message)}</span></div>`).join("") || `<div class="empty">No log lines</div>`;
  } catch (e) { $("#logs").innerHTML = `<div class="err">${esc(e.message)}</div>`; }
}
$("#logLv").addEventListener("click", e => { const b = e.target.closest("button"); if (!b) return; $$("#logLv button").forEach(x => x.classList.toggle("on", x === b)); logLv = b.dataset.v; LOGS.page = 1; LOGS.rows = []; loadLogs(); });
async function loadUpdate(refresh = false) {
  let u; try { u = await api(`/api/system/update${refresh ? "?refresh=true" : ""}`); } catch (e) { $("#upBox").innerHTML = `<div class="err">${esc(e.message)}</div>`; return; }
  $("#upAutoWrap").hidden = !u.in_cluster; $("#upApply").hidden = !u.update_available || u.updating;
  if (!u.in_cluster) { $("#upSub").textContent = "Running from a shell"; $("#upBox").innerHTML = `<div class="muted" style="font-size:13px">${esc(u.note)}</div>`; return; }
  $("#upAuto").checked = !!u.auto;
  const short = d => d ? d.replace("sha256:", "").slice(0, 12) : "—";
  $("#upSub").innerHTML = u.updating ? `<span class="tag caution">Updating, the page reconnects in about a minute</span>` : u.update_available ? `<span class="tag decoy">A newer version is available</span>` : u.error ? `<span class="tag caution">Could not check</span>` : `<span class="tag ok">Up to date</span>`;
  $("#upBox").innerHTML = `<dl class="app" style="background:none;border:0;padding:0"><dl class="kv" style="display:grid;grid-template-columns:auto 1fr;gap:4px 16px;font-size:12.5px;margin:0">
    <dt class="muted">Image</dt><dd class="mono" style="margin:0">${esc(u.image || "—")}</dd>
    <dt class="muted">Running</dt><dd class="mono" style="margin:0">${esc(short(u.digest))}</dd>
    <dt class="muted">Newest published</dt><dd class="mono" style="margin:0">${esc(short(u.latest))}${u.checked_at ? ` <span class="muted">checked ${esc(ago(u.checked_at))}</span>` : ""}</dd>
    <dt class="muted">Automatic</dt><dd style="margin:0">${u.auto ? "Installs new versions by itself when no attack run is in progress (checked every 10 minutes)" : "Off: use Update now"}</dd></dl></dl>
    ${u.error ? `<div class="err" style="margin-top:8px">${esc(u.error)}</div>` : ""}`;
}
$("#upCheck").addEventListener("click", e => busy(e.currentTarget, () => loadUpdate(true)));
$("#upApply").addEventListener("click", e => busy(e.currentTarget, async () => {
  try { await api("/api/system/update", { method: "POST", body: { apply: true } }); toast("Updating: the dashboard restarts with the new version and reconnects by itself", "ok"); loadUpdate(); }
  catch (err) { toast(err.message, "bad"); }
}));
$("#upAuto").addEventListener("change", async e => { try { await api("/api/system/update", { method: "POST", body: { auto: e.target.checked } }); loadUpdate(); } catch (err) { toast(err.message, "bad"); } });
const sysPoll = poller(() => { if (LOGS.page === 1) loadLogs(); }, 5000);
pages.system = {
  enter() { sysPoll.start(); loadUpdate(); }, leave() { sysPoll.stop(); },
  live(s) { const h = s.health; if (!h) return; $("#hcAt").textContent = `Overall ${h.status}`;
    $("#health").innerHTML = h.components.map(c => `<div class="hc2 ${esc(c.status)}"><i></i><div><b>${esc(c.component.replace(/_/g, " "))}</b><span>${esc(c.detail || "")}</span></div></div>`).join(""); },
};

// ---------------------------------------------------------------- boot
// login (only when the dashboard has a password, e.g. on a public link)
fetch(API + "/api/auth/me").then(r => r.json()).then(me => {
  AUTH.on = me.auth; AUTH.role = me.role || "viewer";
  if (me.auth && !me.role) { location.replace("/login"); return; }
  if (!me.auth) return;
  const chips = $(".top .chips");
  if (AUTH.role === "viewer") {
    document.body.classList.add("viewer");
    chips.insertAdjacentHTML("afterbegin", `<span class="chip" title="Read-only access: you can watch everything but not change anything"><i style="background:var(--calm)"></i><span>Viewer</span></span>`);
  }
  chips.insertAdjacentHTML("beforeend", `<button class="btn sm ghost" id="logout">Sign out</button>`);
  $("#logout").addEventListener("click", async () => { await fetch(API + "/api/auth/logout", { method: "POST" }); location.replace("/login"); });
}).catch(() => { });
api("/api/targets/access").then(d => (d.apps || []).forEach(a => { if (a.url) APP_URLS[a.key] = a.url; })).catch(() => { });
connect();
show((location.hash || "#overview").slice(1));
window.addEventListener("hashchange", () => show((location.hash || "#overview").slice(1)));
