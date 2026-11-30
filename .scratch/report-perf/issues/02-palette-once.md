# Emit the diagram palettes once per report

Status: done
Blocked by: –
Spec: ../spec.md
Type: task

## What

- The `zones` + `machines` palettes (`_palettes`, `render/html.py:838`) go into one `<script type="application/json" id="palettes">`; graph blobs stop carrying them; `report_graph.js` reads the shared one.

## Acceptance

- Diagrams render with the same colours in every tab.
- `report.html` shrinks by roughly the repeated palette weight (~17 % on a 3 000-Interface Mission).

## Comments

- Done. Measured on mission3k (3 000 Interfaces): 122.8 → 111.7 MB (−11 MB, −9 %): the repeated palette weight of the spec; the −17 % was estimated on the 62 MB file. Same colours in every tab (Chrome test).
