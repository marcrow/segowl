# Emit the diagram palettes once per report

Status: ready-for-agent
Blocked by: –
Spec: ../spec.md
Type: task

## What

- The `zones` + `machines` palettes (`_palettes`, `render/html.py:838`) go into one `<script type="application/json" id="palettes">`; graph blobs stop carrying them; `report_graph.js` reads the shared one.

## Acceptance

- Diagrams render with the same colours in every tab.
- `report.html` shrinks by roughly the repeated palette weight (~17 % on a 3 000-Interface Mission).
