"""Generated outputs: snapshots of every text view, and escaping of inventory text in the HTML.

Intended change to a view: `UPDATE_SNAPSHOTS=1 uv run pytest`, then review the snapshot diff.
"""

import html
import json
import os
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from segowl.analysis import analyze
from segowl.cli import main
from segowl.inventory import load_inventory
from segowl.nmap import parse_scan
from segowl.render.html import write_html

MISSION = Path(__file__).parent / "fixtures" / "mission"
SNAPSHOTS = Path(__file__).parent / "fixtures" / "snapshots"
DEMO = Path(__file__).parent.parent / "demo"


def _texts(root: Path) -> dict[Path, str]:
    return {
        p.relative_to(root): p.read_text(encoding="utf-8")
        for p in root.rglob("*")
        if p.is_file() and p.name != "report.html"  # HTML: covered by the tests below, bundles Cytoscape
    }


def test_text_views_match_snapshots(tmp_path, monkeypatch, capsys):  # capsys: silences the CLI
    monkeypatch.setattr("sys.argv", ["segowl", str(MISSION), "-o", str(tmp_path)])
    main()
    produced = _texts(tmp_path)
    if os.environ.get("UPDATE_SNAPSHOTS"):
        for rel, text in produced.items():
            (SNAPSHOTS / rel).parent.mkdir(parents=True, exist_ok=True)
            (SNAPSHOTS / rel).write_text(text, encoding="utf-8")
    expected = _texts(SNAPSHOTS)
    assert produced.keys() == expected.keys()
    for rel, text in produced.items():
        assert text == expected[rel], f"{rel} changed (UPDATE_SNAPSHOTS=1 if intended)"


def test_inventory_text_is_escaped_in_the_report(tmp_path, as_built):
    bad = "<x>"
    inv_path = tmp_path / "inv.csv"
    inv_path.write_text(f"ip;zone;type;name;owner\n10.0.0.1;{bad};{bad};{bad};{bad}\n10.0.0.2;b{bad};vm;;\n")
    inv = load_inventory(str(inv_path))
    scan = tmp_path / "10.0.0.1.gnmap"
    scan.write_text("Host: 10.0.0.2 ()\tPorts: 22/open/tcp//ssh///\n")
    a = analyze(inv, {"10.0.0.1": [parse_scan(str(scan), "10.0.0.1")]}, [])
    doc = as_built(open(write_html(a, str(tmp_path)), encoding="utf-8").read())
    assert bad not in doc


def test_report_has_the_seven_big_tabs_and_loads_nothing_from_the_network(
    tmp_path, monkeypatch, capsys, as_built
):
    monkeypatch.setattr("sys.argv", ["segowl", str(DEMO), "-o", str(tmp_path)])
    main()
    doc = as_built((tmp_path / "report.html").read_text(encoding="utf-8"))
    tabs = re.findall(r'data-tab="(\w+)"', doc)
    assert tabs == ["global", "policy", "pivots", "persource", "pertarget", "scans", "diff"]
    assert not re.search(r'<script[^>]+src=|<link[^>]+href="http', doc)  # offline: everything inlined
    assert "mermaid" not in doc.lower()  # every diagram is Cytoscape; the .mmd exports stay files
    assert 'title="At least one open port' in doc  # verdict tooltips
    assert 'class="scan-name"' in doc  # scan names with data attr for JS activation
    assert 'href="/scans/' not in doc  # standalone report: no server links


def _demo_report(tmp_path, monkeypatch) -> str:
    monkeypatch.setattr("sys.argv", ["segowl", str(DEMO), "-o", str(tmp_path)])
    main()
    return (tmp_path / "report.html").read_text(encoding="utf-8")


def _graphs(doc: str) -> list[dict]:
    """Every diagram blob of the report."""
    return [
        json.loads(g) for g in re.findall(r'<div class="graph"><script type="application/json">(.*?)</', doc)
    ]


def test_diagram_palettes_are_emitted_once_for_the_whole_report(tmp_path, monkeypatch, capsys, as_built):
    doc = _demo_report(tmp_path, monkeypatch)
    pal = json.loads(re.search(r'<script type="application/json" id="palettes">(.*?)</', doc).group(1))
    assert sorted(pal["zones"]) == ["admin", "audit", "dmz", "servers", "users"]
    assert pal["machines"]["fw-01"].startswith("#")  # a Machine with Interfaces in several Zones
    graphs = _graphs(as_built(doc))
    assert graphs and not [g["file"] for g in graphs if "zones" in g and not g["file"].startswith("pivot-")]
    # a Pivot Machine diagram adds only its two frames, and keeps no Machine bar
    pivot = next(g for g in graphs if g["file"].startswith("pivot-"))
    assert sorted(pivot["zones"]) == ["Leads to", "Reached from"] and pivot["machines"] == {}


CHROME = shutil.which("google-chrome") or shutil.which("chromium")


def _in_chrome(tmp_path, doc: str, steps: str, after_ms: int = 0):
    """Opens the report in headless Chrome, runs `steps` (a JS function body) once loaded: its value."""
    if not CHROME:
        pytest.skip("no Chrome to open the report")
    run = (
        "async()=>{let r;"
        "const until=async f=>{for(let i=0;i<200&&!f();i++) await new Promise(o=>setTimeout(o,10));};"
        "try{r=await (async()=>{" + steps + "})();}"
        "catch(e){r={error:String(e)};}document.body.dataset.result=JSON.stringify(r);}"
    )
    on_load = f"setTimeout({run},{after_ms})" if after_ms else f"({run})()"
    probe = f"<script>addEventListener('load',()=>{on_load});</script>"
    page = tmp_path / "probe.html"
    page.write_text(doc.replace("</body>", probe + "</body>"), encoding="utf-8")
    out = subprocess.run(
        [
            CHROME,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--window-size=1400,1000",
            "--virtual-time-budget=5000",
            "--dump-dom",
            page.as_uri(),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    ).stdout
    result = json.loads(html.unescape(re.search(r'data-result="(.*?)"', out).group(1)))
    assert not (isinstance(result, dict) and "error" in result), result
    return result


def test_diagrams_take_their_zone_colours_from_the_report_palettes(tmp_path, monkeypatch, capsys):
    doc = _demo_report(tmp_path, monkeypatch)
    zones = json.loads(re.search(r'id="palettes">(.*?)</', doc).group(1))["zones"]
    drawn = _in_chrome(
        tmp_path,
        doc,
        "const out={};for(const t of ['global','pivots','persource','pertarget']){await showTab(t);"
        "out[t]=GRAPHS.filter(g=>g.cy && g.el.offsetParent).flatMap(g=>g.cy.nodes('.zone, .znode')"
        ".map(z=>[z.data('name'), z.data('stroke')]).concat((g.D.center?.ifaces||[])"
        ".map(i=>[i.zone, g.cy.$id('i:'+i.ip).data('bc')])));}return out;",
    )
    # zone frames, and the Interfaces of a Machine bordered with their Zone's colour
    for tab, nodes in drawn.items():
        nodes = [n for n in nodes if n[0] not in ("Reached from", "Leads to")]
        assert nodes and all(stroke == zones[z][1] for z, stroke in nodes), tab


def test_per_source_and_per_target_panes_are_not_in_the_page_until_opened(
    tmp_path, monkeypatch, capsys, deferred_parts
):
    doc = _demo_report(tmp_path, monkeypatch)
    assert 'class="srcpane' not in doc and 'class="tgtpane' not in doc  # no pane parsed into the page
    panes = deferred_parts(doc)
    sources = re.findall(r'<option value="(src_\w+)"', panes.pop("tab-persource"))
    targets = re.findall(r'data-k="(tgt_\w+)"', panes.pop("tab-pertarget"))
    panes = {k: h for k, h in panes.items() if not k.startswith("tab-")}
    assert len(sources) == 3 and targets and set(panes) == set(sources) | set(targets)
    assert all(f'id="{k}"' in h and '<div class="graph">' in h for k, h in panes.items())
    fw = [h for k, h in panes.items() if k.startswith("tgt_") and "<h2>fw-01 " in h]
    assert len(fw) == 1 and "10.20.0.254" in fw[0]  # one pane per Machine, holding all its Interfaces


SHOWN = (
    "const shown=el=>({visible: el.offsetParent!==null, title: el.querySelector('h2').textContent,"
    " diagram: !!el.querySelector('.gcy canvas'), search: el.querySelectorAll('input.filter').length,"
    " open: [...document.querySelectorAll('.'+el.classList[0])].filter(p=>p.offsetParent!==null).length});"
)


def test_opening_a_machine_or_a_source_builds_its_pane(tmp_path, monkeypatch, capsys):
    doc = _demo_report(tmp_path, monkeypatch)
    got = _in_chrome(
        tmp_path,
        doc,
        SHOWN + "const atLoad=document.querySelectorAll('.srcpane, .tgtpane').length;"
        "await showTab('persource'); const first=shown(document.querySelector('.srcpane'));"
        "await showSource('src_H_10_20_0_50'); const src=shown(document.getElementById('src_H_10_20_0_50'));"
        "await showTab('pertarget'); const o=[...document.querySelectorAll('#tgtlist option')]"
        ".find(o=>o.value.startsWith('fw-01 ')); await pickTarget(o.value);"
        "return {atLoad, first, src, tgt: shown(document.getElementById(o.dataset.k))};",
    )
    assert got.pop("atLoad") == 0  # the report opens on the Global view: no pane built yet
    assert got["first"]["visible"] and got["first"]["title"].startswith(
        "auditor"
    )  # the default Source, on load
    assert got["src"]["title"].startswith("jump-dmz") and got["tgt"]["title"].startswith("fw-01 ")
    for pane in got.values():
        assert pane["visible"] and pane["diagram"] and pane["search"] and pane["open"] == 1, pane


def test_a_pane_opened_under_a_port_group_shows_only_the_groups_ports(tmp_path, monkeypatch, capsys):
    doc = _demo_report(tmp_path, monkeypatch)
    cells = _in_chrome(
        tmp_path,
        doc,
        # group 2: db
        "await showTab('persource'); await setGroup('2'); await showSource('src_H_10_20_0_50');"
        "return [...document.querySelectorAll('#src_H_10_20_0_50 [data-p]')]"
        ".filter(el=>el.dataset.p.split(',').includes('22')).map(el=>(el.querySelector('.pl')||el).textContent);",
    )
    assert cells and not [t for t in cells if "22" in t.split(",")]  # ssh open, hidden by the db group


def test_a_target_row_builds_what_each_scan_saw_when_unfolded(tmp_path, monkeypatch, capsys):
    doc = _demo_report(tmp_path, monkeypatch)
    got = _in_chrome(
        tmp_path,
        doc,
        "await showTab('persource'); await showSource('src_H_10_20_0_50');"
        "const row=document.querySelector('#src_H_10_20_0_50 tr.row-more'),"
        " more=row.nextElementSibling, before=more.querySelectorAll('table').length;"
        "row.click(); await until(()=>more.querySelector('table'));"
        "const head=[...more.querySelectorAll('thead th')].map(t=>t.textContent);"
        "return {before, shown: !more.hidden, head};",
    )
    assert got["before"] == 0 and got["shown"]  # built on the click, not with the page
    assert got["head"][0] == "port" and got["head"][-1] == "Port Label" and len(got["head"]) >= 3


# a tab is built when it starts with its content, not with the inert text holding it
BUILT = (
    "[...document.querySelectorAll('section.pane')]"
    ".filter(s=>s.firstElementChild.tagName!=='SCRIPT').map(s=>s.id)"
)


def test_the_report_shows_its_first_tab_and_builds_the_others_in_the_background(
    tmp_path, monkeypatch, capsys
):
    doc = _demo_report(tmp_path, monkeypatch)
    assert _in_chrome(tmp_path, doc, f"return {BUILT};") == ["tab-global"]  # at load
    later = _in_chrome(tmp_path, doc, f"return {BUILT};", after_ms=3000)
    assert later == [
        f"tab-{t}" for t in ["global", "policy", "pivots", "persource", "pertarget", "scans", "diff"]
    ]


def test_a_tab_clicked_before_its_background_build_shows_at_once(tmp_path, monkeypatch, capsys):
    doc = _demo_report(tmp_path, monkeypatch)
    got = _in_chrome(
        tmp_path,
        doc,
        "document.querySelector('.bigtabs a[data-tab=scans]').click();"
        "await until(()=>document.querySelector('#tab-scans input.filter'));"
        "const scans=document.getElementById('tab-scans');"
        "const s={shown: scans.offsetParent!==null, search: scans.querySelectorAll('input.filter').length,"
        " tables: [...scans.querySelectorAll('.tablewrap>table')]"
        ".filter(t=>t.tBodies[0].rows.length>1).length};"
        "await showTab('diff'); const rows=document.querySelectorAll('#diff-out tbody tr').length;"
        "return {scans: s, diff: rows};",
    )
    # every table of the tab has its search box
    assert got["scans"]["shown"] and got["scans"]["search"] == got["scans"]["tables"] >= 2
    assert got["diff"] > 0  # the Diff ran on its first two observation sets


DIFF_ROWS = (
    "const pick=(a,b)=>{document.getElementById('diff-a').value=a;document.getElementById('diff-b').value=b;"
    "runDiff();return [...document.querySelectorAll('#diff-out tbody tr')].map(r=>r.textContent);};"
)


def test_diff_compares_open_ports_with_what_each_side_tested(tmp_path, monkeypatch, capsys):
    doc = _demo_report(tmp_path, monkeypatch)
    rows = _in_chrome(
        tmp_path, doc, DIFF_ROWS + "await showTab('diff'); return pick(0,3);"
    )  # auditor vs jump-dmz
    kinds = Counter(
        next((k for k in ("added", "removed", "not comparable", "unchanged") if r.startswith(k)), "")
        for r in rows
    )
    # removed: open from auditor, tested and not open from jump-dmz; not comparable: jump-dmz did not test it
    assert kinds == {"removed": 65, "not comparable": 1, "unchanged": 38, "": 14}  # "": the verdict changes


def test_the_diff_data_carries_each_coverage_once(tmp_path, monkeypatch, capsys, deferred_parts):
    tab = deferred_parts(_demo_report(tmp_path, monkeypatch))["tab-diff"]
    data = json.loads(re.search(r'id="diff-data">(.*?)</script>', tab)[1])
    assert len(data["tested"]) == len({json.dumps(t, sort_keys=True) for t in data["tested"]}) >= 1
    assert all("tested" not in c for st in data["sets"] for c in st["cells"].values())


def test_the_tag_filter_narrows_the_flow_targets_of_every_tab(tmp_path, monkeypatch, capsys):
    doc = _demo_report(tmp_path, monkeypatch)
    data = json.loads(re.search(r'id="tag-data">(.*?)</script>', doc)[1])
    tags = [t for t, _ in data["tags"]]
    windows = {m for m, ts in data["mt"].items() if tags.index("windows") in ts}
    got = _in_chrome(
        tmp_path,
        doc,
        "TAGF.set(['windows']); const on=el=>!el.classList.contains('tagoff');"
        "const all=q=>[...document.querySelectorAll(q)];"
        "await showTab('pertarget'); const tgt=all('#tgtlist option').map(o=>o.dataset.m);"
        "const rows=all('#tab-pertarget details tbody tr').filter(on).map(r=>r.dataset.m);"
        "await showTab('persource');"
        "const src=[...document.querySelectorAll('.srcpane')].find(p=>p.style.display==='block');"
        "const srows=[...src.querySelectorAll('tbody tr[data-m]')].filter(on).map(r=>r.dataset.m);"
        "await showTab('global'); const zg=GRAPHS.find(g=>g.D.zonegraph);"
        "const counts=[...document.querySelectorAll('.bigtabs [data-cnt]')].map(c=>c.textContent);"
        "const labels=zg.cy.nodes('.znode').map(n=>n.data('label'));"
        "TAGF.set([]); const back=document.querySelectorAll('.tagoff').length;"
        "return {tgt, rows, srows, labels, counts, back,"
        " note: document.getElementById('tagnote').textContent};",
    )
    assert windows and set(got["tgt"]) <= windows and got["tgt"]  # Per target offers the tagged Machines only
    assert set(got["rows"]) <= windows and set(got["srows"]) <= windows and got["srows"]
    assert all(" of " in label for label in got["labels"]), got["labels"]  # Zones recounted
    assert any(" of " in c for c in got["counts"]) and got["counts"][-1] == "not narrowed"  # Diff
    assert got["back"] == 0 and got["note"] == ""  # Show all: everything back
