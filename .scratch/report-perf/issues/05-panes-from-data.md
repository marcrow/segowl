# Build the deferred panes from compact data instead of inert HTML

Status: needs-triage
Blocked by: 03
Spec: ../spec.md
Type: task

## What

Ticket 03 defers the Per source / Per target panes (and the port-detail rows) as inert HTML text: Python renders
them as before, the browser parses them only when opened. The page loads fast, but the file keeps its size
(slightly more: JSON string escaping, ~+6 % on a 3 000-Interface Mission).

Alternative: one compact JSON per Machine / Source (Interfaces, cells, ports, Flow Policy status) and the pane
built in JS, as the Diff tab does (`#diff-data` + `runDiff()`).

- Gain: a much smaller `report.html` (download, disk, the app's iframe).
- Cost: the renderers of these panes (`_flow_row`, `_iface_ports`, `_tested_html`, `_excl_mark`, `_port_detail`,
  `_vb`, `_pg`, …) written a second time in JS, and kept in step with the Python ones; risk of the two drifting.

## Acceptance

- Opening a pane shows exactly what ticket 03 shows.
- `report.html` measurably smaller on a 3 000-Interface Mission (to be set when triaged).
