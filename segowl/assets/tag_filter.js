// SegOWL — the Machine Tag filter (tag-filter): #tag tokens with autocomplete, several tags combine with AND.
// One component for the app Inventory and the report (inlined there, offline): it needs nothing else.
// tags(): [[tag, derived?], …] every tag; machines(): one Set of tags per Machine in the current scope (the counts);
// onChange(selected tags).
function tagFilter(root, {tags, machines, onChange, note = ""}) {
  const E = s => String(s).replace(/[&<>"]/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
  let sel = [], hl = 0, open = false, derived = new Map();
  root.classList.add("tagsel");
  root.innerHTML = '<span>Machine Tags</span><span class="tfbox"><span class="toks"></span><input autocomplete="off" '
    + 'aria-label="Machine Tags filter"><div class="tdd" hidden></div></span><span class="tx" hidden title="Clear the tag filter">✕ clear</span>'
    + (note ? `<span class="note">${note}</span>` : "");
  const toks = root.querySelector(".toks"), inp = root.querySelector("input"), dd = root.querySelector(".tdd"), tx = root.querySelector(".tx");
  const opts = () => { const q = inp.value.replace(/^#/, "").trim().toLowerCase(); return tags().filter(([t]) => !sel.includes(t) && t.includes(q)); };
  // Machines left if the tag were added to the selection (AND)
  function counts() {
    const c = {};
    for (const ts of machines()) if (sel.every(t => ts.has(t))) ts.forEach(t => { c[t] = (c[t] || 0) + 1; });
    return c;
  }
  function draw() {
    derived = new Map(tags());
    root.classList.toggle("act", sel.length > 0);
    toks.innerHTML = sel.map(t => `<span class="selpill${derived.get(t) ? " auto" : ""}">#${E(t)}<span class="x" data-rm="${E(t)}" title="Remove">✕</span></span>`).join("");
    inp.placeholder = sel.length ? "" : "#windows #admin…";
    tx.hidden = !sel.length;
    dd.hidden = !open;
    if (!open) return;
    const o = opts().slice(0, 60), c = counts();
    hl = Math.max(0, Math.min(hl, o.length - 1));
    dd.innerHTML = o.map(([t, a], i) => `<div class="${i === hl ? "hl" : ""}${c[t] ? "" : " zero"}" data-add="${E(t)}"><span class="tp${a ? " auto" : ""}" title="${a ? "derived by an Automation" : "manual"}">#${E(t)}</span><span class="c">${c[t] || 0} Machine${c[t] === 1 ? "" : "s"}</span></div>`).join("")
      || '<div class="none">No tag</div>';
  }
  const set = s => { sel = s; inp.value = ""; hl = 0; draw(); onChange(sel); };
  inp.onfocus = () => { open = true; draw(); };
  inp.oninput = () => { open = true; hl = 0; draw(); };
  inp.onblur = () => { open = false; draw(); };
  inp.onkeydown = e => {
    const o = opts();
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); open = true; hl += e.key === "ArrowDown" ? 1 : -1; draw(); }
    else if ((e.key === "Enter" || (e.key === "Tab" && inp.value)) && open && o[hl]) { e.preventDefault(); set([...sel, o[hl][0]]); }
    else if (e.key === "Backspace" && !inp.value && sel.length) set(sel.slice(0, -1));
    else if (e.key === "Escape") { open = false; draw(); }
  };
  dd.onmousedown = e => { const d = e.target.closest("[data-add]"); e.preventDefault(); if (d) set([...sel, d.dataset.add]); };
  toks.onclick = e => { const x = e.target.closest("[data-rm]"); if (x) set(sel.filter(t => t !== x.dataset.rm)); };
  tx.onclick = () => set([]);
  root.querySelector(".tfbox").onclick = e => { if (e.target === e.currentTarget) inp.focus(); };
  draw();
  return {get: () => sel, set, redraw: draw};
}
