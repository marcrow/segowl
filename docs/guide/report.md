# Reading the report

`report/report.html` is one self-contained file: it opens without network, on the client's offline machine
too. It is regenerated whenever a Mission file changes, by hand or from the app.

It opens on the Global view at once, even with thousands of Machines; the other tabs, each Source and each
Machine are unpacked when opened. That needs JavaScript and a browser from 2023 on (Chrome / Edge 80+,
Firefox 113+, Safari 16.4+).

## Verdicts

The verdict of a Source → Interface pair, from most permissive to most closed:

| Mark | Verdict | Meaning |
|---|---|---|
| `OPEN` | OPEN | At least one open port: a service is reachable. |
| `o` | REACHABLE | Closed ports (RST): the flow crosses the segmentation, no service listens. |
| `~` | ALIVE | Answers ping/ARP, no port gets through: scan it deeper. Never in a `-Pn` Scan. |
| `x` | BLOCKED | Down, or only filtered ports under `-Pn`. |
| `.` | UNSEEN | Absent from the scan output. |
| `⊘` | EXCLUDED | All observations removed by exclusion Automations. |

## Two views of the same scans

**Per Zone**: every Zone pair, the open ports on each edge.

![Zone view](../img/tutorial/zone-view.svg)

**Per Source**: everything one Source reaches, grouped by Zone.

![Source view](../img/tutorial/source-view.svg)

🟥 ✕ open, denied: Finding · 🟧 ? open, undeclared · 🟩 ✓ open, allowed · dashed: reachable, no open port ·
port numbers: **bold** = admin port, red = denied by the Flow Policy.

Zones get their own hue, never red, amber or green: those belong to the Flow Policy. Each multi-interface
Machine has its own colour; single-interface Machines stay white.

## The tabs

| Tab | What you find |
|---|---|
| **Global view** | Zone diagram, Zone and host matrices |
| **Flow Policy** | Findings, undeclared flows, rules and how many flows each decided |
| **Pivot Machines** | Machines spanning several Zones that a Source reaches: one hop into their other Zones |
| **Per source** | What each Source reaches |
| **Per target** | Who reaches each target |
| **Scans** | Every Scan, Coverage, anomalies, and the [Exclusion Automations](automations.md) section (match counts, affected Zones) |
| **Diff** | Before / after, Source vs Source |

The **Port Group** chips filter every tab at once. Matrix cells show in a tooltip the Scans behind their
verdict. The **Show exclusions** toggle reveals excluded ports and masked Findings greyed out in every table
(state saved in localStorage). Diagrams, Pivot cards and Diff are not affected.

**Machine Tags** narrows every tab to the flows whose **target** Machine carries all the tags you type
(`#windows #admin`: AND, manual and derived tags alike; the list says how many Machines each tag would
leave, a tag leaving none is greyed). The tab cards read "n of m"; Per target, Pivot Machines and the Flow
Policy tables keep the tagged Machines only; Per source keeps each Source's tagged targets and hides a Source
reaching none; the host matrix keeps their columns; the Zone matrix and the global diagram are recounted
("2 of 9"), a Zone pair reaching no tagged target fades. Scans and Diff describe the Scans themselves: they
are not narrowed, and say so. The cyan underline of the top bar shows a tag filter is on (amber: a Port
Group; both combine). It works offline and is not remembered: reopening the file shows everything.

**Joined Machines**: when the Mission's `machine_names.csv` joins several names into one Machine (see
[Machine names](machine-names.md)), the report header counts the joins, and the Pivot Machines tab lists
each joined Machine with its real names and what joined them (`srv001 · srv001-adm (suffix -adm)`,
`old-box-17 (same-machine, line 4)`): the reader checks every join without the Mission folder. The Pivot
card, the Per target pane (its picker finds a Machine by any of its real names) and the diagram tooltips
repeat them.

**Derived tags** from [Automations](automations.md) appear as extra columns in the inventory tables (Global
view, Per source, Per target) alongside manual tags. When exclusion Automations mask open observations, the
report metadata warns about hidden Findings and Pivot Machines.

### Retest: the Diff tab

![Retest compared cell by cell](../img/tutorial/retest.svg)

Compare the open ports of any two Scans or Source Views: over time (same Source, before / after a fix) or
across Sources. A port is *added* / *removed* only if the other side tested it; otherwise it is *not
comparable* (XML Coverage required).

### Asymmetric flows

In the Anomalies: A reaches B while B → A is blocked, typically a one-way firewall rule. Reported only when
both are Sources and both directions tested common ports.

## Into your own report

Diagrams have an **Export PNG** button. Next to `report.html`, the folder holds text outputs to paste or
process:

| File | Content |
|---|---|
| `matrix_zones.md` | Zone → Zone matrix |
| `matrix_hosts.md` / `.csv` | Host → host matrix |
| `exposure_targets.md` | Who reaches what, per target |
| `findings.md` | Findings and undeclared flows (with a Flow Policy) |
| `observed_flows.csv` | One row per Source → Interface → open port, with Machine, Zone, type, your columns, decision, Scans |
| `observed_zone_flows.csv` | Observed open flows in Flow Policy format, to start a policy |
| `segmentation.mmd`, `mermaid/<ip>.mmd` | Mermaid diagrams (global, per Source); `segmentation_hosts.mmd` with `--host-graph` |
