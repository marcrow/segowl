// SegOWL — Saved Queries page (saved-query 03): a condition typed on top, the diagram of its matches live.
// Data: GET /api/queries (the Kit's and the Mission's), POST /api/queries (save / update), POST /api/queries/run.
// The diagram is report_graph.js's (D.sources): each Source in its Zone frame, or apart (Options); its options are the report's.
"use strict";
let Q = {fp: "", kit: [], mission: []}, CTX = {}, R = null, loaded = null, GR = null, seq = 0;
const off = new Set();  // Sources toggled off: a view filter, never saved
let ghosts = true;  // the matched Machines' other Interfaces, grey
function groupSet() { return null; }  // report_graph.js asks the report's Port Group filter: none here

// ---------------------------------------------------------------- sidebar and buttons
function side() {
  const item = (q, k, i) => `<div class="sq ${loaded && loaded.k === k && loaded.name === q.name ? "on" : ""}" data-k="${k}" data-i="${i}" title="${esc(q.condition)}">
    <div class="n">${esc(q.name)}</div><code>${esc(q.condition)}</code></div>`;
  $("#kitq").innerHTML = Q.kit.map((q, i) => item(q, "kit", i)).join("") || '<div class="none">None</div>';
  $("#misq").innerHTML = Q.mission.map((q, i) => item(q, "mission", i)).join("") || '<div class="none">None yet: type a condition, then Save as…</div>';
  document.querySelectorAll(".sq").forEach(el => el.onclick = () => {
    const q = Q[el.dataset.k][+el.dataset.i]; loaded = {...q, k: el.dataset.k};
    $("#q").value = q.condition; CE.update(); side(); buttons(); go();
  });
}
function buttons() {
  const text = $("#q").value.trim(), same = loaded && loaded.condition === text, upd = $("#upd"), sv = $("#save");
  upd.style.display = loaded && loaded.k === "mission" && !same && text ? "" : "none";  // .btn overrides [hidden]
  upd.textContent = loaded ? `Update “${loaded.name}”` : "";
  sv.disabled = !!same; sv.textContent = same ? "Saved ✓" : "Save as…"; sv.classList.toggle("pri", !same);
}
function fields() {
  $("#fields").innerHTML = "Insert: " + [...FIELDS.map(f => [f, f + " = "]), ["has(…)", "has("], ["not", "not "]].map(([t, ins]) => `<code data-ins="${esc(ins)}">${esc(t)}</code>`).join("")
    + (CTX.groups || []).map(g => `<code class="g" data-ins="port = @${esc(g)} " title="Port Group">@${esc(g)}</code>`).join("");
  $("#fields").onclick = e => { const c = e.target.closest("[data-ins]"); if (!c) return;
    const q = $("#q"), p = q.selectionStart ?? q.value.length, ins = (p && !/[\s(]$/.test(q.value.slice(0, p)) ? " " : "") + c.dataset.ins;
    q.value = q.value.slice(0, p) + ins + q.value.slice(p); q.focus(); q.setSelectionRange(p + ins.length, p + ins.length); changed(); };
}

// ---------------------------------------------------------------- run (debounced; an invalid condition keeps the last valid diagram)
async function go() {
  const text = $("#q").value.trim(), n = ++seq;
  if (!text) { R = null; $("#q").classList.remove("bad"); $("#qerr").innerHTML = ""; paint(); return; }
  const r = await api("/api/queries/run", {condition: text}).catch(e => ({error: e.message}));
  if (n !== seq) return;  // a later keystroke already asked
  $("#q").classList.toggle("bad", !!r.error);
  $("#qerr").innerHTML = r.error ? `${esc(r.error)}${R ? ' <span class="stale">· the diagram still shows the last valid condition</span>' : ""}` : "";
  if (r.error) return;
  R = {...r, cond: text}; paint();
}
const runSoon = debounce(go, 300);
function changed() { buttons(); runSoon(); }

// ---------------------------------------------------------------- the diagram model: the Sources, the Interfaces in their Zones (report_graph.js places the Sources)
function model(rows) {
  const H = R.hosts, node = ip => ({ip, name: H[ip].name, zone: H[ip].zone, type: H[ip].type, machine: H[ip].machine, multi: H[ip].multi, ...(H[ip].why ? {why: H[ip].why} : {})});
  const by = new Map();
  for (const [s, d, l, st, pol, admin] of rows) {
    if (!by.has(d)) by.set(d, new Map());
    const m = by.get(d); if (!m.has(s)) m.set(s, {open: false, reach: false, ports: new Map()});
    const f = m.get(s);
    if (st === "open") { f.open = true; f.ports.set(l, {l, admin, st: pol || null}); }
    else if (st === "closed" || st === "unfiltered") f.reach = true;
  }
  const srcs = [...new Set(rows.map(r => r[0]))], nodes = [];
  for (const [d, m] of by) nodes.push({...node(d), links: [...m].map(([s, f]) => ({to: s, verdict: f.open ? "OPEN" : f.reach ? "REACHABLE" : "BLOCKED",
    ports: [...f.ports.values()], cross: H[s].zone !== H[d].zone}))});
  if (ghosts) {
    const ms = new Set(nodes.map(t => t.machine));
    for (const ip of Object.keys(H)) if (!by.has(ip) && ms.has(H[ip].machine)) nodes.push({...node(ip), ghost: true, note: "other Interface", noteCol: "#94a3b8"});
  }
  return {file: "saved-query", sources: true, inward: false, center: {machine: "Sources", ifaces: srcs.map(node)}, nodes,
    zones: R.palettes.zones, machines: R.palettes.machines};
}
function draw(D) {
  const el = $("#g");
  if (!GR) {
    el.innerHTML = `<script type="application/json">${JSON.stringify(D).replace(/</g, "\\u003c")}</script>`;
    GR = initGraph(el);
    GR.cy.on("tap", "node.tgt", e => info(e.target.data("t")));
    GR.cy.on("tap", e => { if (e.target === GR.cy) $("#info").hidden = true; });
  } else GR.D = withPalettes(D);
  GR.draw(GR);
}

// ---------------------------------------------------------------- paint: Source toggles, counts, diagram, matches
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const LEGEND = `<span class="legend"><span><i style="background:#dc2626"></i>denied (Finding)</span><span><i style="background:#f59e0b"></i>undeclared</span>
  <span><i style="background:#16a34a"></i>allowed</span><span><i style="background:#64748b"></i>not open (dashed)</span></span>`;
function paint() {
  $("#empty").hidden = !!(R && R.rows.length);
  $("#empty").textContent = R ? "No observation matches this condition." : "Type a condition, or pick a saved query.";
  $("#g").hidden = !(R && R.rows.length);
  if (!R) { ["#stats", "#srcs", "#tbl"].forEach(s => { $(s).innerHTML = ""; }); $("#msum").textContent = "Matches"; $("#info").hidden = true; return; }
  const per = s => new Set(R.rows.filter(r => r[0] === s).map(r => r[1])).size;
  $("#srcs").innerHTML = '<span class="small muted">Sources:</span>' + R.sources.map(s => { const n = per(s.ip);
    return `<button class="chip ${off.has(s.ip) || !n ? "" : "on"}" data-src="${esc(s.ip)}" ${n ? "" : "disabled"} title="${esc(s.ip)}"><b>${esc(s.name)}</b> <span style="opacity:.75">${esc(s.zone)} · ${n}</span></button>`; }).join("")
    + `<label class="small" style="margin-left:auto"><input type="checkbox" id="ghosts" ${ghosts ? "checked" : ""}> Show the matched Machines' other Interfaces (grey)</label>`;
  document.querySelectorAll("[data-src]").forEach(b => b.onclick = () => { const k = b.dataset.src; off.has(k) ? off.delete(k) : off.add(k); paint(); });
  $("#ghosts").onchange = e => { ghosts = e.target.checked; paint(); };
  const rows = R.rows.filter(r => !off.has(r[0]));
  if (rows.length) draw(model(rows));
  const ifs = new Set(rows.map(r => r[1])).size, nodes = GR && rows.length ? GR.cy.nodes(".tgt, .iface").length : 0, flows = GR && rows.length ? GR.cy.edges(".flow").length : 0;
  $("#stats").innerHTML = `<span><b>${rows.length}</b> observation${rows.length === 1 ? "" : "s"}${R.total > R.rows.length ? ` (first ${R.rows.length} of ${R.total})` : ""}</span>
    <span><b>${ifs}</b> Interfaces</span><span class="${nodes > 150 ? "dense" : ""}">${plural(nodes, "node")} · ${plural(flows, "flow")} drawn</span>`
    + (R.portable ? "" : '<span class="muted">names a Zone, Machine or Source: Mission only</span>') + LEGEND;
  table(rows);
}
function table(rows) {
  const H = R.hosts, cap = 500, name = ip => H[ip].name || ip;
  const sorted = rows.slice().sort((a, b) => name(a[0]).localeCompare(name(b[0])) || H[a[1]].zone.localeCompare(H[b[1]].zone) || name(a[1]).localeCompare(name(b[1])) || a[2].localeCompare(b[2], undefined, {numeric: true}));
  $("#msum").textContent = `Matches (${plural(rows.length, "observation")}${rows.length < R.rows.length ? `, ${R.rows.length - rows.length} hidden with their Source` : ""}) · hover a row to find its flow`;
  $("#tbl").innerHTML = rows.length ? `<table class="m"><tr><th>Source</th><th>→ Machine</th><th>Interface</th><th>Zone</th><th>Port</th><th>State</th><th>Flow Policy</th></tr>`
    + sorted.slice(0, cap).map(([s, d, l, st, pol]) => `<tr data-s="${esc(s)}" data-d="${esc(d)}"><td class="mono">${esc(name(s))} <span class="muted">${esc(H[s].zone)}</span></td>
      <td class="mono">${esc(H[d].machine)}</td><td class="mono">${esc(d)}</td><td>${esc(H[d].zone)}</td><td class="mono">${esc(l)}</td>
      <td><span class="st ${esc(st)}">${esc(st)}</span></td><td>${pol ? `<span class="pol ${esc(pol)}">${esc(pol)}</span>` : ""}</td></tr>`).join("") + "</table>"
    + (rows.length > cap ? `<div class="small muted" style="padding:6px 8px">+${rows.length - cap} more observations</div>` : "") : "";
  const clear = () => GR && GR.cy.elements().removeClass("hl sib");
  $("#tbl").onmouseover = e => { const tr = e.target.closest("tr[data-d]"); if (!GR || !tr) return; clear();
    GR.cy.$id(`e:${tr.dataset.d}>${tr.dataset.s}`).addClass("hl"); GR.cy.$id(tr.dataset.d).addClass("sib"); };
  $("#tbl").onmouseleave = clear;
}
// Click an Interface: its Machine, Zones, tags, and every matched observation per Source
function info(t) {
  const H = R.hosts, h = H[t.ip], zones = [...new Set(Object.values(H).filter(x => x.machine === h.machine).map(x => x.zone))].filter(z => z !== h.zone);
  const by = {};
  R.rows.filter(r => r[1] === t.ip).forEach(([s, , l, st, pol]) => (by[s] ||= []).push(`${esc(l)} <span class="st ${esc(st)}">${esc(st)}</span>${pol ? ` <span class="pol ${esc(pol)}">${esc(pol)}</span>` : ""}`));
  $("#info").innerHTML = `<span class="x" title="Close">✕</span><b class="mono">${esc(h.machine)}</b> ${esc(t.ip)} · ${esc(h.zone)}${zones.length ? ` · also in ${zones.map(esc).join(", ")}` : ""}`
    + `<div class="muted">tags: ${h.tags.length ? h.tags.map(esc).join(", ") : "none"}</div>`
    + (Object.keys(by).length ? Object.entries(by).map(([s, l]) => `<div>from <b>${esc(H[s].name || s)}</b>: ${l.join(" · ")}</div>`).join("") : `<div class="muted">No matched observation: ${R.sources.some(s => s.ip === t.ip) ? "a Source, its flows leave from it" : "another Interface of the Machine"}.</div>`);
  $("#info").hidden = false;
  $("#info .x").onclick = () => { $("#info").hidden = true; };
}

// ---------------------------------------------------------------- save (.mback modal, never prompt())
async function openSave() {
  const text = $("#q").value.trim();
  if (!text) return toast("Type a condition first");
  if (!R || R.cond !== text) await go();
  if (!R || R.cond !== text) return toast("Fix the condition first");
  $("#savecond").textContent = text;
  $("#saveport").innerHTML = R.portable ? "Portable (names no Zone, Machine or Source): it can go to the Auditor Kit and serve on every Mission."
    : "Names a Zone, Machine or Source: it stays in this Mission (<code>saved_queries.ini</code>).";
  $("#savename").value = ""; $("#savebg").classList.add("vis"); setTimeout(() => $("#savename").focus(), 50);
}
const closeSave = () => $("#savebg").classList.remove("vis");
async function store(name, update) {
  const condition = $("#q").value.trim();
  try { Q = await api("/api/queries", {name, condition, update, fp: Q.fp}); }
  catch (e) { if (e.status === 409) Q = await api("/api/queries"); side(); return toast(e.message); }
  loaded = {name, condition, k: "mission"}; closeSave(); side(); buttons(); toast(`${update ? "Updated" : "Saved"} “${name}”`);
}
$("#save").onclick = openSave;
$("#upd").onclick = () => store(loaded.name, true);
$("#saveok").onclick = () => { const n = $("#savename").value.trim(); if (!n) return $("#savename").focus(); store(n, false); };
$("#savename").onkeydown = e => { if (e.key === "Enter") $("#saveok").click(); };
$("#savex").onclick = $("#savecancel").onclick = closeSave;
$("#savebg").onclick = e => { if (e.target.id === "savebg") closeSave(); };
document.addEventListener("keydown", e => { if (e.key === "Escape") closeSave(); });
$("#new").onclick = () => { loaded = null; $("#q").value = ""; CE.update(); side(); buttons(); go(); $("#q").focus(); };

// ---------------------------------------------------------------- boot
const CE = condEditor($("#q"), $("#hl"), $("#cdd"), () => CTX);
$("#q").addEventListener("input", changed);
$("#q").addEventListener("keydown", e => { if (e.key === "Enter" && !$("#cdd").classList.contains("on")) go(); });
(async () => {
  [Q, CTX] = await Promise.all([api("/api/queries"), api("/api/automations/context")]);
  if (Q.error) toast(Q.error);
  fields(); side(); buttons(); paint();
})();
