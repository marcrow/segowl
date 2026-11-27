// SegOWL — the condition editor of the Automations and Saved Queries pages: syntax highlighting overlaid on the
// input and a context-aware autocomplete. One condition language (automations.py): mirror its words here.
"use strict";
const FIELDS = ["port", "state", "protocol", "zone", "machine", "tag", "source", "from", "policy", "cross", "pivot"];
const OPS = ["=", "!="];
const LOGIC = ["and", "or"];
const FUNCS = ["has", "not"];
const STATE_VALS = ["open", "closed", "filtered", "unfiltered"];
const PROTO_VALS = ["tcp", "udp"];
const POLICY_VALS = ["allow", "deny", "undeclared"];
const BOOL_VALS = ["true", "false"];
const COMMON_PORTS = ["22", "80", "443", "445", "3389", "8080", "8443", "53", "25", "110", "143", "993", "995", "3306", "5432", "1433", "27017", "6379", "9200"];

function hlTokenize(text) {
  const out = [];
  let i = 0, n = text.length;
  while (i < n) {
    if (/\s/.test(text[i])) { out.push({t: text[i], k: "s"}); i++; continue; }
    if (text[i] === "(" || text[i] === ")") { out.push({t: text[i], k: "p"}); i++; continue; }
    if (text[i] === '"') {
      let j = text.indexOf('"', i + 1);
      if (j < 0) j = n;
      out.push({t: text.slice(i, j + 1), k: "v"});
      i = j + 1; continue;
    }
    if (text.slice(i, i + 2) === "!=") { out.push({t: "!=", k: "op"}); i += 2; continue; }
    if (text[i] === "=") { out.push({t: "=", k: "op"}); i++; continue; }
    let j = i;
    while (j < n && !/[\s"()=]/.test(text[j]) && text.slice(j, j + 2) !== "!=") j++;
    const w = text.slice(i, j), low = w.toLowerCase();
    out.push({t: w, k: FIELDS.includes(low) || low === "has" ? "f" : LOGIC.includes(low) || low === "not" ? "l" : w.startsWith("@") ? "g" : "v"});
    i = j;
  }
  return out;
}

// input, hl (the overlay), dd (the dropdown); ctx(): {zones, machines, tags, sources, groups} for the values
function condEditor(input, hl, dd, ctx) {
  const update = () => {
    const text = input.value;
    hl.innerHTML = text ? hlTokenize(text).map(t => t.k === "s" ? t.t : `<span class="${t.k}">${esc(t.t)}</span>`).join("") : "";
  };
  // what the cursor expects: 1 a term (field, has, not), 2 an operator, 3 a value, 4 and / or
  function context() {
    const v = input.value, toks = hlTokenize(v).filter(t => t.k !== "s");
    const partial = v.endsWith(" ") || v.endsWith("(") || !v.length ? "" : (toks.length ? toks.pop().t : "");
    let pos = 1, field = null;
    for (const {t} of toks) {
      const l = t.toLowerCase();
      if (t === "(") pos = 1;
      else if (t === ")") pos = 4;
      else if (pos === 1) { if (FIELDS.includes(l)) { pos = 2; field = l; } }
      else if (pos === 2) pos = 3;
      else if (pos === 3) pos = 4;
      else if (LOGIC.includes(l)) pos = 1;
    }
    return {pos, partial, field};
  }
  function suggestions() {
    const {pos, partial, field} = context(), C = ctx(), q = s => s.includes(" ") ? `"${s}"` : s;
    let items = [];
    if (pos === 1) items = [...FIELDS.map(f => ({t: f, cat: "field"})), {t: "has(", cat: "func"}, {t: "not", cat: "logic"}];
    else if (pos === 4) items = LOGIC.map(l => ({t: l, cat: "logic"}));
    else if (pos === 2) items = OPS.map(o => ({t: o, cat: "op"}));
    else if (field === "port") items = [...(C.groups || []).map(g => ({t: "@" + g, cat: "Port Group"})), ...COMMON_PORTS.map(p => ({t: p, cat: "port"}))];
    else {
      const vals = {state: STATE_VALS, protocol: PROTO_VALS, policy: POLICY_VALS, cross: BOOL_VALS, pivot: BOOL_VALS,
        zone: C.zones, from: C.zones, machine: C.machines, source: C.sources, tag: C.tags}[field] || [];
      items = vals.map(x => ({t: q(x), cat: field}));
    }
    const p = partial.toLowerCase();
    if (p) items = items.filter(i => i.t.toLowerCase().startsWith(p) && i.t.toLowerCase() !== p);
    return items.slice(0, 14);
  }
  let sel = -1;
  function show() {
    update();
    const items = suggestions();
    if (!items.length || document.activeElement !== input) { dd.classList.remove("on"); return; }
    sel = -1;
    dd.innerHTML = items.map((it, i) => `<div data-i="${i}" data-v="${esc(it.t)}"><span class="cat">${esc(it.cat)}</span>${esc(it.t)}</div>`).join("");
    dd.classList.add("on");
  }
  function pick(i) {
    const el = dd.children[i]; if (!el) return;
    const {partial} = context(), v = input.value;
    input.value = v.slice(0, v.length - partial.length) + el.dataset.v + (el.dataset.v.endsWith("(") ? "" : " ");
    dd.classList.remove("on"); update(); input.focus();
    input.dispatchEvent(new Event("input"));
  }
  dd.onmousedown = e => { const d = e.target.closest("[data-i]"); e.preventDefault(); if (d) pick(+d.dataset.i); };
  input.addEventListener("input", show);
  input.addEventListener("focus", show);
  input.addEventListener("blur", () => setTimeout(() => dd.classList.remove("on"), 150));
  input.addEventListener("keydown", e => {
    if (!dd.classList.contains("on")) return;
    const items = dd.querySelectorAll("div");
    if (e.key === "ArrowDown") { e.preventDefault(); sel = Math.min(sel + 1, items.length - 1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); sel = Math.max(sel - 1, 0); }
    else if ((e.key === "Enter" || e.key === "Tab") && sel >= 0) { e.preventDefault(); pick(sel); return; }
    else if (e.key === "Escape") { dd.classList.remove("on"); return; }
    else return;
    items.forEach((d, j) => d.classList.toggle("sel", j === sel));
  });
  return {update};
}
