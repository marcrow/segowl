// SegOWL — Scans page, step 2 (local-app 04): Sources × Scan Profiles progress, scripts, upload, exclude.
// Own scope: the scan builder (app_profiles.js) shares the page.
"use strict";
(() => {
const msg = (text, cls) => { $("#msg").innerHTML = text ? `<div class="${cls}"></div>` : ""; if (text) $("#msg").firstChild.textContent = text; };
let D = null;
const candLabel = c => [c.ip, c.name, c.zone].filter(Boolean).join(" · ");
const draftModified = name => window.SegDraft?.modified && window.SegDraft.name === name;
// the profile being edited above shows its draft's badge, so the switch changes it here at once
const tcpudp = p => window.SegDraft?.name === p.name ? window.SegDraft.tcpudp : p.counts.udp > 0;
const has = (src, base) => src.files.some(f => !f.excluded && f.name.replace(/\.(xml|gnmap|nmap)$/i, "") === base);
const progress = (s, p) => { const got = p.expected.filter(b => has(s, b)), done = p.expected.length > 0 && got.length === p.expected.length;
  return {done, missing: p.expected.filter(b => !has(s, b)), state: done ? "✓ done" : got.length ? `${got.length}/${p.expected.length} Scans` : "not run"}; };

function render() {
  $("#candl").innerHTML = D.candidates.map(c => `<option value="${esc(c.ip)}" label="${esc(candLabel(c))}"></option>`).join("");
  $("#cand").placeholder = D.candidates.length ? "Add a Source: type an IP, a name or a Zone" : "every inventory IP is already a Source";
  const picked = $("#zp").value;  // render() runs on its own change: keep the pick, the rebuild would reset it
  $("#zp").innerHTML = D.profiles.map(p => `<option>${esc(p.name)}</option>`).join("") || `<option value="">no Scan Profile yet</option>`;
  if (D.profiles.some(p => p.name === picked)) $("#zp").value = picked;
  $("#zip").href = D.profiles.length && D.sources.length ? "/api/scripts.zip?profile=" + encodeURIComponent($("#zp").value) : "#";
  if (!D.sources.length) { $("#grid").innerHTML = `<tr><td class="muted" style="padding:16px">No Source yet: add one above (the IPs you will scan from).</td></tr>`; return; }
  $("#grid").innerHTML = `<tr><th>Source</th>${D.profiles.map(p => `<th title="expects ${esc(p.expected.join(", "))}">${esc(p.name)} ${udpBadge(tcpudp(p))}</th>`).join("")}<th>Scans in the folder</th></tr>`
    + D.sources.map(s => `<tr data-src="${esc(s.ip)}"><td><b>${esc(s.ip)}</b>${s.name ? " · " + esc(s.name) : ""}<div class="small muted">${esc(s.zone)}${s.known ? "" : '<span style="color:#8a1a1a">not in the inventory: ignored by the report</span>'}</div>`
      + (s.files.length ? "" : `<button class="btn sm" data-rm="${esc(s.ip)}" style="margin-top:4px">Remove</button>`) + `</td>`
      + D.profiles.map((p, i) => { const {done, state} = progress(s, p);
        return `<td class="${done ? "done" : "todo"}"><button class="cellbtn" data-cell="${i}" title="the command and the script to run on ${esc(s.ip)}">${state}${draftModified(p.name) ? " · <i>modified</i>" : ""} <span class="muted">⌘</span></button></td>`; }).join("")
      + `<td><div class="files">${s.files.map(f => `<div><span class="${f.excluded ? "ex" : ""}${f.error ? " scan-err" : ""}">${esc(f.name)}</span>${f.error ? `<span class="pill err" title="${esc(f.error)}">unreadable XML</span>` : ""}<button class="btn sm" data-src="${esc(s.ip)}" data-name="${esc(f.name)}" data-ex="${f.excluded ? "" : "1"}">${f.excluded ? "re-include" : "exclude"}</button></div>`).join("")}</div>`
      + `<label class="btn sm" style="margin-top:4px">Add files…<input type="file" multiple accept=".xml,.gnmap,.nmap" hidden></label> <span class="small muted">or drop them on the row</span></td></tr>`).join("");
  $("#grid").querySelectorAll("button[data-name]").forEach(b => b.onclick = async () => {
    try { D = await api("/api/scans/move", {src: b.dataset.src, name: b.dataset.name, exclude: !!b.dataset.ex}); render(); namesLine(); toast(b.dataset.ex ? "Excluded: kept in excluded/, no longer read" : "Re-included"); }
    catch (e) { msg(e.message, "err"); }
  });
  $("#grid").querySelectorAll("button[data-rm]").forEach(b => b.onclick = async () => {
    try { D = await api("/api/scans/source/remove", {ip: b.dataset.rm}); render(); toast(`Source ${b.dataset.rm} removed`); msg(""); }
    catch (e) { msg(e.message, "err"); }
  });
  $("#grid").querySelectorAll("button[data-cell]").forEach(b => b.onclick = () => openDrawer(b.closest("tr").dataset.src, D.profiles[+b.dataset.cell].name));
  $("#grid").querySelectorAll("tr[data-src]").forEach(tr => {
    // "dropping", not "drop": .drop is the dropdown class (position:absolute) and pulled the rows out of the table
    tr.ondragover = e => { e.preventDefault(); tr.classList.add("dropping"); };
    tr.ondragleave = e => { if (!tr.contains(e.relatedTarget)) tr.classList.remove("dropping"); };
    tr.ondrop = e => { e.preventDefault(); tr.classList.remove("dropping"); upload(tr.dataset.src, e.dataTransfer.files); };
    const input = tr.querySelector("input[type=file]");
    input.onchange = () => upload(tr.dataset.src, input.files);
  });
}
// a Source's cell (scans-steps): its command, script and Add files… in a drawer; a modified profile offers no script
const drawer = Object.assign(document.createElement("div"), {className: "mback side"});
document.body.append(drawer);
let opened = null; // "ip|profile" while the drawer shows it
const closeDrawer = () => { drawer.classList.remove("vis"); opened = null; };
drawer.onmousedown = e => { if (e.target === drawer) closeDrawer(); };
document.addEventListener("keydown", e => { if (e.key === "Escape" && opened) closeDrawer(); });
function copyCmds(text) {
  const select = () => { getSelection().selectAllChildren(drawer.querySelector(".cmds")); toast("Selected: press Ctrl+C to copy"); };
  if (!navigator.clipboard) return select(); // plain HTTP away from localhost
  navigator.clipboard.writeText(text).then(() => toast("Command copied"), select);
}
async function openDrawer(ip, name) {
  const key = opened = ip + "|" + name, mod = draftModified(name);
  const q = `src=${encodeURIComponent(ip)}&profile=${encodeURIComponent(name)}`;
  const r = await (mod ? api("/api/profiles/preview", {...window.SegDraft.body, src: ip}) : api("/api/scans/command?" + q)).catch(e => ({errors: [e.message]}));
  const s = D.sources.find(x => x.ip === ip), p = D.profiles.find(x => x.name === name);
  if (opened !== key || !s || !p) return;
  const {state, missing} = progress(s, p), cmds = r.commands || [], targets = r.targets ?? r.counts?.targets;
  drawer.innerHTML = `<div class="drawer" role="dialog" aria-modal="true" aria-label="${esc(ip)} · ${esc(name)}"><button class="btn sm x" title="Close (Esc)">✕</button>
    <h3>${esc(ip)}${s.name ? " · " + esc(s.name) : ""}</h3><div class="small muted">${s.zone ? "Zone " + esc(s.zone) + " · " : ""}${targets ?? "?"} targets: the inventory minus this Source's own Interfaces, narrowed by the profile's Targeting</div>
    <p style="margin:12px 0 6px"><b>${esc(name)}</b> ${udpBadge(tcpudp(p))} <span class="small muted">· ${state}${missing.length && missing.length < p.expected.length ? " · missing " + esc(missing.join(", ")) : ""}</span></p>
    ${mod ? `<div class="warn">${esc(name)} is modified above: these are the draft's commands. Save or discard the changes to download its script.</div>` : ""}
    ${(r.errors || []).map(e => `<div class="err">${esc(e)}</div>`).join("")}${(r.warnings || []).map(w => `<div class="warn">${esc(w)}</div>`).join("")}
    <div class="cmds">${cmds.map((c, i) => `<div class="small muted" style="margin-top:8px">${cmds.length > 1 ? `Scan ${i + 1}/${cmds.length} · ` : ""}${esc(c.label)}${cmds.length > 1 && i === 0 ? " — nmap would intersect --top-ports with -p, so they run separately; SegOWL merges both into the Source View" : ""}</div><pre class="cmd">${esc(c.cmd)}</pre>`).join("")}</div>
    <div class="toolbar">${mod ? "" : `<a class="btn pri" href="/api/script?${q}" title="the script to run on ${esc(ip)}: targets and commands">⬇ Script</a>`}
      ${cmds.length ? `<button class="btn" data-copy>⧉ Copy command</button>` : ""}<label class="btn">Add files…<input type="file" multiple accept=".xml,.gnmap,.nmap" hidden></label></div></div>`;
  drawer.querySelector(".x").onclick = closeDrawer;
  if (cmds.length) drawer.querySelector("[data-copy]").onclick = () => copyCmds(cmds.map(c => c.cmd).join("\n"));
  const input = drawer.querySelector("input[type=file]");
  input.onchange = () => upload(ip, input.files).then(() => opened === key && openDrawer(ip, name));
  drawer.classList.add("vis"); drawer.querySelector(".x").focus();
}
// what the Scans bring for the inventory (inventory-names-from-scans 04): shown only when something waits
async function namesLine() {
  const w = await namesWaiting().catch(() => null), p = w && w.pending;
  const parts = p ? [p.fills.length && `<b>${p.fills.length}</b> resolved name(s)`, p.extra.length && `<b>${p.extra.length}</b> IP(s) not in the inventory`,
    p.conflicts.length && `${p.conflicts.length} conflict(s) to settle`].filter(Boolean) : [];
  $("#sline").innerHTML = p && p.any ? `<div class="scanline">⇄ <span>${parts.join(" · ")}</span><a class="btn sm pri" href="/inventory#names">Update the inventory →</a></div>` : "";
}
async function upload(src, files) {
  for (const f of files) {
    try { D = await api(`/api/scans/upload?src=${encodeURIComponent(src)}&name=${encodeURIComponent(f.name)}`, f, true); toast(`${f.name} stored for ${src}`); msg(""); }
    catch (err) { msg(`${f.name}: ${err.message}`, "err"); toast(err.message); } // the toast shows over the drawer
  }
  render(); namesLine();
}
$("#adds").onclick = async () => {
  const q = $("#cand").value.trim().toLowerCase();
  if (!q) return;
  // an exact IP, or the one candidate whose IP · name · Zone contains what was typed
  const hits = D.candidates.filter(c => c.ip === q || candLabel(c).toLowerCase().includes(q));
  const c = hits.find(c => c.ip === q) || (hits.length === 1 && hits[0]);
  if (!c) { msg(hits.length ? `${hits.length} Sources match "${q}": pick one in the list` : `no inventory IP matches "${q}"`, "err"); return; }
  try { D = await api("/api/scans/source", {ip: c.ip}); $("#cand").value = ""; msg(""); render(); toast(`Source ${c.ip} added: scans/${c.ip}/`); } catch (e) { msg(e.message, "err"); }
};
$("#cand").onkeydown = e => { if (e.key === "Enter") $("#adds").click(); };
$("#zp").onchange = render;
$("#zip").onclick = e => {
  if (window.SegDraft?.modified && window.SegDraft.name === $("#zp").value) { e.preventDefault(); toast(`${$("#zp").value} is modified above: save or discard the changes first`); return; }
  if ($("#zip").getAttribute("href") === "#") { e.preventDefault(); toast("Add a Source and a Scan Profile first"); }
};
window.addEventListener("draftchange", () => D && render());
window.addEventListener("profiles-saved", async () => { try { D = await api("/api/scans"); render(); } catch (e) { msg(e.message, "err"); } });
(async () => { try { D = await api("/api/scans"); render(); } catch (e) { msg(e.message, "err"); } namesLine(); })();
})();
