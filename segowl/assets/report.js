let GROUP='';  // index of the selected Port Group, '' = all ports
// Exclusion toggle: body.show-excluded reveals greyed-out excluded rows/cells
function toggleExcluded(){
  document.body.classList.toggle('show-excluded');
  try{localStorage.setItem('segowl-show-excluded', document.body.classList.contains('show-excluded')?'1':'');}catch(e){}
}
try{if(localStorage.getItem('segowl-show-excluded')==='1') document.body.classList.add('show-excluded');}catch(e){}
// Draws the diagrams of scope that are shown (report_graph.js); Cytoscape needs a visible, sized box.
function renderVisible(scope){ if(scope) drawVisibleGraphs(scope); }
// Big tabs; the open tab is kept in the URL hash, so a reload (or a shared link) reopens it.
async function showTab(id){
  const pane=document.getElementById('tab-'+id);
  if(!pane) return;
  document.querySelectorAll('.pane').forEach(p=>p.classList.toggle('active', p===pane));
  document.querySelectorAll('.bigtabs a').forEach(t=>t.classList.toggle('on', t.dataset.tab===id));
  history.replaceState(null, '', '#'+id);
  await buildTab(pane);
  freeze(pane);
  // Per source / Per target: the default Source / Machine, built when its tab is first shown
  const src=pane.querySelector('#srcsel'), tgt=pane.querySelector('#tgtlist option');
  if(src && !pane.querySelector('.srcpane')) await showSource(src.value);
  if(tgt && !pane.querySelector('.tgtpane')) await pickTarget(tgt.value);
  renderVisible(pane);
}
// Inert text (html.py _deferred: gzip, base64) -> the element it holds, in its place; once, however many wait for it.
function build(s){
  return s.built ||= new Response(new Blob([Uint8Array.from(atob(s.textContent), c=>c.charCodeAt(0))]).stream()
    .pipeThrough(new DecompressionStream('gzip'))).text()
    .then(h=>{ s.insertAdjacentHTML('beforebegin', h); const el=s.previousElementSibling; s.remove(); return el; });
}
// Every tab but the first comes as inert text: built once the first is shown, one after the other (a click builds
// one at once), with what the page gives on load (table search and sort, Scan links, the Port Group filter, the Diff).
function buildTab(pane){
  const s=pane.querySelector(':scope>script[data-pane]');
  if(!s || s.dataset.pane!==pane.id) return pane.ready;
  return pane.ready ||= build(s).then(()=>{
    enhanceTables(pane); linkScans(pane); initDiff(pane);
    if(GROUP!=='') filterPorts(groupSet(), pane);
    if(KEEP) applyTags(pane);
  });
}
window.addEventListener('load',()=>{
  const todo=[...document.querySelectorAll('section.pane')];
  const next=()=>{ if(todo.length) Promise.resolve(buildTab(todo.shift())).then(()=>setTimeout(next)); };
  requestAnimationFrame(()=>setTimeout(next));  // after the first tab is painted
});
// Per source / Per target panes come as inert text too: built when first opened, likewise.
function openPane(key){
  const s=document.querySelector(`script[data-pane="${key}"]`);
  if(!s) return Promise.resolve(document.getElementById(key));
  return s.ready ||= build(s).then(el=>{
    enhanceTables(el); linkScans(el);
    if(GROUP!=='') filterPorts(groupSet(), el);
    if(KEEP) applyTags(el);
    return el;
  });
}
const PICKED={};  // the last Source / Machine asked for: a slower earlier pick never replaces it
async function showSource(key){
  PICKED.src=key;
  const el=await openPane(key);
  if(PICKED.src!==key || !el) return;
  document.querySelectorAll('.srcpane').forEach(p=>p.style.display=p===el?'block':'none');
  renderVisible(el);
}
// Port Group filter: keeps only the OPEN flows on the group's ports, in tables (data-p) and diagrams.
// Port label ('22' = tcp, 'udp:161') inside proto -> [[lo,hi]] ranges; mirrors ports.port_label/in_port_set.
function inRanges(label, byProto){
  const [proto, port]=label.includes(':')?label.split(':'):['tcp', label];
  return (byProto[proto]||[]).some(([lo,hi])=>+port>=lo && +port<=hi);
}
// Port Group chips: the active one is filled; the bar is underlined while a group filters.
function pickGroup(btn){
  document.querySelectorAll('.gchip').forEach(b=>b.classList.toggle('on', b===btn));
  setGroup(btn.dataset.g);
}
// Open ports of an element, admin ones bold, '+n' beyond cap. Mirrors html.py _ports_html.
function portsHtml(labels, admin, cap){
  const t=labels.map(l=>admin.includes(l)?'<b>'+l+'</b>':l);
  return cap && t.length>cap ? t.slice(0,cap).join(',')+' <small>+'+(t.length-cap)+'</small>' : t.join(',');
}
// Freezes the column widths of the visible matrices (measured unfiltered), so tiles never jump.
function freeze(scope){
  const todo=[...scope.querySelectorAll('table.mx:not([data-frozen])')].filter(t=>t.offsetWidth);
  if(!todo.length) return;
  const set=groupSet(); if(set) filterPorts(null);
  todo.forEach(t=>{ t.dataset.frozen=1; t.querySelectorAll('thead th').forEach(th=>th.style.minWidth=th.getBoundingClientRect().width+'px'); });
  if(set) filterPorts(set);
}
function groupSet(){ return GROUP===''?null:JSON.parse(document.getElementById('port-groups').textContent)[+GROUP]; }
// Changes only the port text of each element (data-p); the Flow Policy icon, bold and tile stay. A tile with no
// port of the group reads as unseen.
function filterPorts(set, scope=document){
  scope.querySelectorAll('[data-p]').forEach(el=>{
    if(el.dataset.orig===undefined){el.dataset.orig=el.innerHTML; el.dataset.cls=el.className;}
    el.innerHTML=el.dataset.orig; el.className=el.dataset.cls; el.style.display='';
    if(!set) return;
    const keep=el.dataset.p.split(',').filter(x=>x && inRanges(x, set)), pl=el.querySelector('.pl')||el;
    if(keep.length) pl.innerHTML=portsHtml(keep, (el.dataset.b||'').split(','), +el.dataset.cap||0);
    else if(/\bv-/.test(el.dataset.cls)){el.innerHTML='<span class="pl">–</span>'; el.className=el.dataset.cls.replace(/\b[vp]-\w+/g,'')+' v-none';}
    else{pl.textContent=''; if(el.tagName==='LI') el.style.display='none';}
  });
  scope.querySelectorAll('[data-pr]').forEach(r=>{r.style.display=!set||inRanges(r.dataset.pr, set)?'':'none';});
  scope.querySelectorAll('.card').forEach(c=>{
    const li=[...c.querySelectorAll('li[data-p]')];
    if(li.length) c.style.display=li.some(l=>l.style.display!=='none')?'':'none';
  });
}
function setGroup(g){
  freeze(document.querySelector('.pane.active'));
  GROUP=g;
  document.body.classList.toggle('grp', g!=='');
  filterPorts(groupSet());
  graphsChanged();
  renderVisible(document.querySelector('.pane.active'));
}
window.addEventListener('DOMContentLoaded',()=>{
  const h=location.hash.slice(1);
  if(document.getElementById('tab-'+h)) showTab(h); else renderVisible(document.querySelector('.pane.active'));
});
// Every table (matrices aside): one search field above it, sort on a header click (again: reverse). Plain
// <table>s stay copyable into an audit report. A detail row (tr.more) follows its row.
function rowGroups(t){
  const g=[];
  [...t.tBodies[0].rows].forEach(r=>{ if(r.classList.contains('more') && g.length) g[g.length-1].push(r); else g.push([r]); });
  return g;
}
function filterRows(inp){
  const q=inp.value.toLowerCase().trim();
  rowGroups(inp.nextElementSibling.querySelector('table')).forEach(([r, ...more])=>{
    const hit=r.textContent.toLowerCase().includes(q);
    r.style.display=hit?'':'none'; more.forEach(m=>m.style.display=hit?'':'none');
  });
}
function sortBy(th){
  const t=th.closest('table'), i=[...th.parentNode.children].indexOf(th), dir=th.dataset.s==='asc'?'desc':'asc';
  th.parentNode.querySelectorAll('th').forEach(x=>x.dataset.s=''); th.dataset.s=dir;
  const key=g=>(g[0].cells[i]?g[0].cells[i].textContent.replace(/^[▸▾] /,'').trim():'');
  const groups=rowGroups(t).sort((x,y)=>key(x).localeCompare(key(y),undefined,{numeric:true,sensitivity:'base'})*(dir==='asc'?1:-1));
  groups.forEach(g=>g.forEach(r=>t.tBodies[0].appendChild(r)));
}
function enhanceTables(scope){
  scope.querySelectorAll('.tablewrap>table:not(.mx)').forEach(t=>{
    if(t.dataset.ready || !t.tBodies[0] || t.tBodies[0].rows.length<2) return;
    t.dataset.ready=1;
    const inp=document.createElement('input');
    inp.type='search'; inp.className='filter'; inp.placeholder='Search this table…'; inp.oninput=()=>filterRows(inp);
    t.parentNode.before(inp);
    t.querySelectorAll('thead th').forEach(th=>{ th.dataset.s=''; th.onclick=()=>sortBy(th); });
  });
}
// Target details: a row with open ports unfolds what each Scan saw on each port.
async function toggleMore(tr){
  const m=tr.nextElementSibling, s=m.querySelector('script');
  if(s){ if(s.built) return; linkScans(await build(s)); }  // built on the first unfold (a second click waits for it)
  m.hidden=!m.hidden;
  const th=tr.querySelector('th'); th.textContent=(m.hidden?'▸ ':'▾ ')+th.textContent.slice(2);
}
// Served by the app (not a standalone file): Scan names link to the Scan file.
function linkScans(scope){
  if(location.protocol!=='file:') scope.querySelectorAll('.scan-name[data-scan]').forEach(sp=>{
    const a=document.createElement('a'); a.href='/scans/'+sp.dataset.scan.split('/').map(encodeURIComponent).join('/');
    a.target='_blank'; a.textContent=sp.textContent; a.onclick=e=>e.stopPropagation();
    sp.replaceWith(a);
  });
}
window.addEventListener('DOMContentLoaded',()=>{ enhanceTables(document); linkScans(document); });
// Scan Diff: compares the open ports of two observation sets (a Scan or a Source View) per target.
function esc(s){ return String(s).replace(/[&<>"]/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'})[c]); }
function testedOn(cell, label){
  if(!cell) return false;            // target absent from that side's output
  if(cell.tested===null) return null; // non-XML Scan: unknown
  return inRanges(label, cell.tested);
}
function sideState(cell, label){
  if(cell && cell.open.includes(label)) return 'open';
  const t=testedOn(cell, label);
  return t===true?'not open':t===null?'unknown':'not tested';
}
const DIFF_ORDER=['added','removed','not comparable','unchanged'];
function runDiff(){
  const D=JSON.parse(document.getElementById('diff-data').textContent);
  for(const s of D.sets) for(const c of Object.values(s.cells)) c.tested=c.t===null?null:D.tested[c.t];  // Coverages, once
  const A=D.sets[+document.getElementById('diff-a').value], B=D.sets[+document.getElementById('diff-b').value];
  const name=ip=>D.targets[ip]?D.targets[ip].name:ip, zone=ip=>D.targets[ip]?D.targets[ip].zone:'';
  const rows=[], verdicts=[];
  for(const t of new Set([...Object.keys(A.cells), ...Object.keys(B.cells)])){
    const a=A.cells[t], b=B.cells[t], va=a?a.v:'UNSEEN', vb=b?b.v:'UNSEEN';
    if(a && b && va!==vb) verdicts.push([t, va, vb]);  // a target only one side scanned is not a change
    for(const p of new Set([...(a?a.open:[]), ...(b?b.open:[])])){
      const inA=a&&a.open.includes(p), inB=b&&b.open.includes(p);
      const kind=inA&&inB?'unchanged':inB?(testedOn(a,p)===true?'added':'not comparable')
                                          :(testedOn(b,p)===true?'removed':'not comparable');
      rows.push([kind, t, p, sideState(a,p), sideState(b,p)]);
    }
  }
  rows.sort((x,y)=>DIFF_ORDER.indexOf(x[0])-DIFF_ORDER.indexOf(y[0]) || name(x[1]).localeCompare(name(y[1])) || x[2].localeCompare(y[2], undefined, {numeric:true}));
  const count=k=>rows.filter(r=>r[0]===k).length;
  const summary=DIFF_ORDER.map(k=>`<span class="d-${k.replace(' ','-')}">${count(k)} ${k}</span>`).join('');
  const vt=verdicts.map(([t,va,vb])=>`<tr><th>${esc(name(t))}</th><td>${esc(zone(t))}</td><td>${va}</td><td>${vb}</td></tr>`).join('');
  const pt=rows.map(([k,t,p,sa,sb])=>`<tr><td class="d-${k.replace(' ','-')}">${k}</td><th>${esc(name(t))}</th><td>${esc(zone(t))}</td><td>${esc(p)}</td><td>${sa}</td><td>${sb}</td></tr>`).join('');
  document.getElementById('diff-out').innerHTML=
    `<p><b>A</b> ${esc(A.label)}<br><b>B</b> ${esc(B.label)}</p><div class="legend">${summary}</div>`+
    `<h3>Open ports</h3>`+
    `<div class="tablewrap"><table><thead><tr><th>change</th><th>target</th><th>zone</th><th>port</th><th>A</th><th>B</th></tr></thead><tbody>${pt||'<tr><td colspan="6">No open port on either side.</td></tr>'}</tbody></table></div>`+
    `<h3>Verdict changes</h3><p class="legend">Targets present in both outputs only.</p><div class="tablewrap"><table><thead><tr><th>target</th><th>zone</th><th>A</th><th>B</th></tr></thead><tbody>${vt||'<tr><td colspan="4">None.</td></tr>'}</tbody></table></div>`;
  enhanceTables(document.getElementById('diff-out'));
}
function initDiff(scope){
  const b=scope.querySelector('#diff-b');
  if(!b) return;
  b.selectedIndex=Math.min(1, b.options.length-1);
  runDiff();
}
// Per target: the search names a Machine (name · IPs · zones, from the datalist); show its pane, draw it then.
async function pickTarget(v){
  const o=[...document.querySelectorAll('#tgtlist option')].find(o=>o.value===v); if(!o) return;
  PICKED.tgt=v;
  const el=await openPane(o.dataset.k);
  if(PICKED.tgt!==v) return;
  document.querySelectorAll('.tgtpane').forEach(p=>p.style.display=p===el?'block':'none');
  renderVisible(el);
}
// Copies open ports ready for nmap -p; where the clipboard API is missing or refused: textarea fallback.
function copyPorts(btn){
  const t=btn.dataset.ports, o=btn.textContent;
  const done=()=>{btn.textContent='Copied ✓'; btn.classList.add('ok'); setTimeout(()=>{btn.textContent=o; btn.classList.remove('ok');},1400);};
  const fallback=()=>{const a=document.createElement('textarea'); a.value=t; document.body.appendChild(a); a.select(); document.execCommand('copy'); a.remove(); done();};
  if(navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(t).then(done, fallback); else fallback();
}

// Machine Tag filter (tag-filter 02): the Machines carrying every picked tag (AND, manual + derived); it narrows the
// flow TARGETS of every tab but Scans and Diff. Data: #tag-data (html.py _tag_filter). Not remembered on reopen.
let KEEP=null;  // Set of the Machines kept, null = no tag filter
let TD=null;
const tagData=()=>TD||=JSON.parse(document.getElementById('tag-data').textContent);
const keepM=m=>!KEEP || KEEP.has(m), keepI=i=>keepM(tagData().ifm[i]);
const tagsOf=m=>new Set((tagData().mt[m]||[]).map(i=>tagData().tags[i][0]));
const ofN=(n, m)=>KEEP && n!==m ? `<span class="of">${n}</span> of ${m}` : String(m);
function setTags(sel){
  const D=tagData();
  KEEP=sel.length ? new Set(Object.keys(D.mt).filter(m=>{ const ts=tagsOf(m); return sel.every(t=>ts.has(t)); })) : null;
  document.body.classList.toggle('tagged', !!KEEP);
  // tab counts "n of m"; Scans and Diff say they are not narrowed
  const cnt=k=>document.querySelector(`.bigtabs [data-cnt="${k}"]`);
  const put=(k, html)=>{ const c=cnt(k); if(!c) return; if(c.dataset.orig===undefined) c.dataset.orig=c.innerHTML; c.innerHTML=KEEP?html:c.dataset.orig; };
  const reached=[...new Set(Object.values(D.zt).flat())];  // target Interfaces reached, as the tab counts them
  put('pivots', ofN(D.pv.filter(keepM).length, D.pv.length));
  put('persource', ofN(Object.values(D.src).filter(l=>l.some(keepI)).length, Object.keys(D.src).length));
  put('pertarget', ofN(reached.filter(keepI).length, reached.length));
  put('policy', `${ofN(D.fd.filter(keepI).length, D.fd.length)} Findings · ${ofN(D.ud.filter(keepI).length, D.ud.length)} undeclared`);
  ['scans', 'diff'].forEach(k=>{ const c=cnt(k); if(!c) return; c.dataset.orig??=c.innerHTML; put(k, c.dataset.orig+'<span class="notn">not narrowed</span>'); });
  const note=document.getElementById('tagnote');
  note.innerHTML=KEEP ? `<div class="tagnote"><span>Narrowed to the Machines tagged <b>${sel.map(esc).join(' + ')}</b> (flow targets): ${reached.filter(keepI).length} of ${reached.length} reached Interfaces. Scans and Diff are not narrowed. Not saved: reopening the report shows everything.</span><a onclick="TAGF.set([])">Show all</a></div>` : '';
  applyTags(document);
  graphsChanged();
  renderVisible(document.querySelector('.pane.active'));
}
function applyTags(scope){
  const D=tagData();
  scope.querySelectorAll('[data-m]').forEach(el=>{ if(el.tagName!=='OPTION') el.classList.toggle('tagoff', !keepM(el.dataset.m)); });
  // Host matrix: a target column of an untagged Machine is hidden
  scope.querySelectorAll('table.mx').forEach(t=>{
    const off=[...t.tHead.rows[0].cells].map(th=>th.dataset.mc!==undefined && !keepM(th.dataset.mc));
    if(!off.some(Boolean) && !t.querySelector('.tagoff')) return;
    [...t.rows].forEach(r=>[...r.cells].forEach((c, i)=>c.classList.toggle('tagoff', off[i])));
  });
  // Zone matrix: each cell counts the target Interfaces of the tagged Machines it reaches, out of all
  scope.querySelectorAll('td[data-z]').forEach(td=>{
    const l=D.zt[td.dataset.z]||[], n=l.filter(keepI).length;
    let sm=td.querySelector('small.tagof'); if(sm) sm.remove();
    td.classList.toggle('tag0', !!KEEP && l.length>0 && !n);
    if(KEEP && l.length) td.insertAdjacentHTML('beforeend', `<small class="tagof">${n} of ${l.length} targets</small>`);
  });
  // Per target: the Machine list offers the tagged Machines only; the one shown follows
  const list=scope.querySelector('#tgtlist');
  if(list){
    list.all||=[...list.options];
    list.replaceChildren(...list.all.filter(o=>keepM(o.dataset.m)));
    const shown=[...document.querySelectorAll('.tgtpane')].find(p=>p.style.display==='block');
    if(list.options[0] && (!shown || !keepM(shown.dataset.m))){ document.getElementById('tgtq').value=''; pickTarget(list.options[0].value); }
  }
  // Per source: a Source reaching no tagged target is hidden
  const sel=scope.querySelector('#srcsel');
  if(sel){
    [...sel.options].forEach(o=>{ o.hidden=!!KEEP && !(D.src[o.dataset.ip]||[]).some(keepI); });
    [...sel.querySelectorAll('optgroup')].forEach(g=>{ g.hidden=[...g.children].every(o=>o.hidden); });
    const first=[...sel.options].find(o=>!o.hidden);
    if(first && sel.selectedOptions[0] && sel.selectedOptions[0].hidden){ sel.value=first.value; showSource(first.value); }
  }
}
let TAGF=null;
window.addEventListener('DOMContentLoaded',()=>{
  const el=document.getElementById('tagf'); if(!el) return;
  const D=tagData(), ms=Object.keys(D.mt).map(tagsOf);
  TAGF=tagFilter(el, {tags:()=>D.tags, machines:()=>ms, onChange:setTags,
    note:'Narrows every tab to the flow targets carrying all of them (AND); Scans and Diff stay whole.'});
});
