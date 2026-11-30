// SegOWL — Machine names tab (machine-names ticket 05, prototype variant A). A draft of machine_names.csv, previewed live:
// every edit goes through POST /api/machine-names/preview (the server's resolver, one source of truth), Save writes it.
"use strict";
let saved = null, draft = null, fp = "", onlyUnsaved = false, leaving = false, busy = Promise.resolve();
const dirty = () => !!draft && draft.text !== saved.text;
const P = () => draft.preview, PS = () => saved.preview;
const zoneChip = z => { const c = ZONE_COLORS[Math.max(0, P().zones.indexOf(z)) % ZONE_COLORS.length];
  return `<span class="zonechip" style="background:${c[0]};border-color:${c[1]};color:${c[2]}">${esc(z)}</span>`; };
const sig = m => m.name + "=" + m.members.map(x => x.ip).sort().join(",");
const whyCls = w => w.startsWith("same-machine") ? "man" : w.startsWith("kept apart") ? "apart" : "";
const lineSet = d => new Set(d.text.split("\n").map(l => l.trim()));

// ---------------------------------------------------------------- edits: the draft (server-computed), undo
const U = undoable(() => ({text: draft ? draft.text : ""}), s => { busy = busy.then(() => preview(s.text)).then(render); });
async function preview(text, op) { draft = await api("/api/machine-names/preview", {text, op}); return draft; }
function edit(op, label) {
  busy = busy.then(async () => {
    try { const d = await preview(draft.text, op); U.changed(label); render(); return d; }
    catch (e) { toast(e.message); }
  });
  return busy;
}
async function save() {
  const d = await api("/api/machine-names", {text: draft.text, fp});
  saved = draft = d; fp = d.fp; U.changed("saved machine_names.csv"); render();
  toast("Saved: the analysis and the report now join these Machines");
}
async function load() {
  saved = draft = await api("/api/machine-names"); fp = saved.fp; U.clear(); render();
}

// ---------------------------------------------------------------- left: affixes and the rules the gestures wrote
function form() {
  const R = P().rules, RS = PS().rules, onDisk = lineSet(saved);
  const chips = k => `<div class="chips">${R[k].map(a => `<span class="pill ${RS[k].some(x => x.v === a.v) ? "" : "unsv"}"
      title="strips ${a.hits} name(s) · line ${a.line}">${esc(a.v)} <span class="hits">${a.hits}</span>
      <span class="x" data-rm="${a.line}" title="Remove">✕</span></span>`).join("")}
    <input id="in-${k}" placeholder="${k === "suffix" ? "-adm, then Enter" : "adm-, then Enter"}" autocomplete="off"></div>`;
  const pairs = (k, op, none) => R[k].map(p => { const u = !onDisk.has(p.text);
    return `<div class="pair ${u ? "unsv" : ""}"><span class="ln">line ${p.line}</span><span class="mono">${esc(p.a)}</span>${op}
      <span class="mono">${esc(p.b)}</span><span class="x" data-rm="${p.line}" title="Remove this rule">✕</span>
      ${u ? '<span class="badge unsv">unsaved</span>' : ""}</div>`; }).join("") || `<div class="small muted">${none}</div>`;
  return `<div class="mn-h">Suffixes <span class="muted small">the number: names it strips</span></div>${chips("suffix")}
    <div class="mn-h">Prefixes</div>${chips("prefix")}
    <div class="mn-h">Joined by hand <span class="muted small">one Machine, shown as the first name</span></div>
    ${pairs("same", "=", "None yet.")}
    <div class="mn-h">Kept apart <span class="muted small">never joined, whatever the affixes say</span></div>
    ${pairs("different", "≠", "None yet.")}
    <div class="mn-hint"><b>Join two Machines</b>: in <a href="/inventory">Inventory</a>, right-click a row → <i>Join to a
      Machine…</i><br><b>Separate a name</b>: <i>Separate</i> on the right, or right-click the row in Inventory.<br>
      Each gesture adds a rule here; ✕ removes it.</div>`;
}

// ---------------------------------------------------------------- right: the live preview, against the file on disk
function previewHtml() {
  const p = P(), ps = PS(), d = dirty(), savedSig = new Set(ps.machines.map(sig)), names = new Set(p.machines.map(m => m.name));
  const was = {}; ps.machines.forEach(m => m.members.forEach(x => was[x.ip] = m.name + "|" + x.why));
  const gone = d ? ps.machines.filter(m => !names.has(m.name)) : [];
  const multi = p.machines.filter(m => m.zones.length > 1).length;
  const card = (m, cls) => `<div class="mach ${cls}"><div class="hd"><b>${esc(m.name)}</b>${m.zones.map(zoneChip).join(" ")}
      ${m.zones.length > 1 ? `<span class="mn-span">spans ${m.zones.length} Zones · Pivot candidate</span>` : ""}
      ${cls === "unsaved" ? '<span class="badge unsv">unsaved</span>' : cls === "gone" ? '<span class="badge unsv">unsaved · no longer joined</span>' : ""}</div>
    <table>${m.members.map(x => `<tr class="${d && cls !== "gone" && was[x.ip] !== m.name + "|" + x.why ? "chg" : ""}">
      <td class="ip">${esc(x.ip)}</td><td class="z">${zoneChip(x.zone)}</td><td class="mono">${esc(x.name)}</td>
      <td class="mn-why ${whyCls(x.why)}">${esc(x.why || "bears the name")}</td>
      <td class="a">${cls !== "gone" && x.why ? `<button class="btn sm" data-sep="${esc(x.name)}" title="Not the same Machine">Separate</button>` : ""}</td></tr>`).join("")}</table></div>`;
  const unsaved = p.machines.filter(m => !savedSig.has(sig(m)));
  return `<div style="display:flex;gap:14px;align-items:baseline;flex-wrap:wrap">
      <span class="mn-big ${d ? "chg" : ""}">${p.machines.length}</span><span>Machine${p.machines.length === 1 ? "" : "s"} joined
      ${d ? `<span class="muted">(on disk: ${ps.machines.length})</span>` : ""}</span>
      <span class="muted">· ${multi} span several Zones · ${p.interfaces} Interfaces → ${p.n_machines} Machines</span></div>
    ${p.errors.map(e => `<div class="err">${esc(e)}</div>`).join("")}
    ${p.warnings.map(e => `<div class="warn small">${esc(e)}</div>`).join("")}
    ${p.machines.length ? "" : '<p class="muted">No name joined yet. Declare a suffix (try <code>-adm</code>) and watch the Machines appear.</p>'}
    ${d ? `<label class="small" style="display:block;margin:6px 0"><input type="checkbox" id="onlyu" ${onlyUnsaved ? "checked" : ""}>
      Show only the unsaved changes <span class="muted">(${unsaved.length + gone.length})</span></label>` : ""}
    ${p.machines.map(m => { const u = d && !savedSig.has(sig(m)); return onlyUnsaved && d && !u ? "" : card(m, u ? "unsaved" : ""); }).join("")}
    ${gone.map(m => card(m, "gone")).join("")}`;
}
function fileHtml() {
  const a = saved.text.split("\n"), b = draft.text.split("\n"), sa = new Set(a), sb = new Set(b);
  const diff = b.map(l => sa.has(l) ? esc(l) : `<span class="add">${esc(l)}</span>`).join("\n")
    + a.filter(l => !sb.has(l)).map(l => `\n<span class="del">${esc(l)}</span>`).join("");
  return `<div><div class="small muted">On disk</div><pre>${esc(saved.text) || '<span style="opacity:.6">(no file yet)</span>'}</pre></div>
    <div><div class="small muted">${dirty() ? "Draft, not saved (green: added, red: removed)" : "Draft = on disk"}</div><pre>${dirty() ? diff : ""}</pre></div>`;
}
function render() {
  const f = document.activeElement && document.activeElement.id;
  $("#form").innerHTML = form(); $("#pv").innerHTML = previewHtml(); $("#filebox").innerHTML = fileHtml();
  const errs = P().errors.length, d = dirty();
  $("#save").disabled = !d || !!errs; $("#discard").disabled = !d;
  status(errs ? "Cannot save: fix the lines in red" : d ? "Unsaved changes" : "Saved ✓", errs ? "err" : d ? "" : "ok");
  if (f && $("#" + f)) $("#" + f).focus();
}

// ---------------------------------------------------------------- leaving with unsaved changes: a modal, never a native popup
addEventListener("beforeunload", e => { if (dirty() && !leaving) { e.preventDefault(); e.returnValue = ""; } });
function askLeave(href) {
  const errs = P().errors.length, a = new Set(saved.text.split("\n")), b = new Set(draft.text.split("\n"));
  const n = [...b].filter(l => !a.has(l)).length + [...a].filter(l => !b.has(l)).length;
  const back = document.createElement("div"); back.className = "mback";
  back.innerHTML = `<div class="modal" role="dialog" aria-modal="true"><div class="top"><img src="/static/logo.svg" alt="">
      <div><div class="small" style="opacity:.8">Machine names</div><h3>Unsaved changes</h3></div>
      <button class="x" data-m="stay" title="Stay (Esc)">✕</button></div>
    <div class="bd"><p>${n} line${n === 1 ? "" : "s"} of <code>machine_names.csv</code> changed and ${n === 1 ? "is" : "are"} not
      saved. The analysis and the report still use the file on disk.</p>
      ${errs ? '<div class="err small">The draft does not load: it cannot be saved as is.</div>' : ""}</div>
    <div class="ft"><button class="btn" data-m="stay">Stay</button><button class="btn" data-m="drop">Leave without saving</button>
      <button class="btn pri" data-m="save" ${errs ? "disabled" : ""}>Save and leave</button></div></div>`;
  document.body.append(back); requestAnimationFrame(() => back.classList.add("vis"));
  const close = () => { back.classList.remove("vis"); setTimeout(() => back.remove(), 200); document.removeEventListener("keydown", esck, true); };
  const esck = e => { if (e.key === "Escape") { e.stopPropagation(); close(); } };
  const go = () => { leaving = true; location.href = href; };
  document.addEventListener("keydown", esck, true);
  back.onclick = async e => {
    const b = e.target.closest("[data-m]"), m = e.target === back ? "stay" : b && b.dataset.m; if (!m) return;
    if (m === "stay") return close();
    if (m === "drop") return go();
    try { await save(); go(); } catch (err) { close(); toast("Not saved: " + err.message); }
  };
  setTimeout(() => back.querySelector('[data-m="save"]:not([disabled])')?.focus(), 50);
}

// ---------------------------------------------------------------- wiring
document.addEventListener("click", e => {
  const t = e.target, link = t.closest("a[href]");
  if (link && dirty() && link.target !== "_blank" && !link.getAttribute("href").startsWith("#")) { e.preventDefault(); return askLeave(link.href); }
  if (t.dataset.rm) return edit({remove: +t.dataset.rm}, "removed " + (draft.text.split("\n")[t.dataset.rm - 1] || "").trim());
  if (t.dataset.sep) return edit({separate: t.dataset.sep}, "separate " + t.dataset.sep)
    .then(d => d && toast(`Draft: ${d.log.join("  ")}${d.also.length ? "  · also separated: " + d.also.join(", ") : ""}`));
  if (t.id === "save") return save().catch(err => toast("Not saved: " + err.message));
  if (t.id === "discard") { draft = saved; U.changed("discarded the draft"); return render(); }
  if (t.id === "helpb") { const h = $("#help"); h.hidden = !h.hidden; t.textContent = h.hidden ? "? Help" : "Hide help"; }
});
document.addEventListener("keydown", e => {
  const m = /^in-(suffix|prefix)$/.exec(e.target.id || "");
  if (!m || e.key !== "Enter") return;
  const k = m[1], v = e.target.value.trim().toLowerCase(); if (!v) return;
  if (P().rules[k].some(a => a.v === v)) return toast(`${v} is already declared`);
  if (v.includes(";")) return toast("No ; in an affix");
  edit({add: `${k};${v}`}, `${k} ${v}`);
});
document.addEventListener("change", e => { if (e.target.id === "onlyu") { onlyUnsaved = e.target.checked; $("#pv").innerHTML = previewHtml(); } });
load().catch(e => status("Not loaded: " + e.message, "err"));
