# Draw a Source diagram with a thousand Interfaces fast

Status: needs-triage
Blocked by: –
Spec: ../spec.md
Type: task

## What

Opening Per source on mission3k takes ~2.2 s (before and after 03): the Cytoscape diagram of a Source reaching
1 432 Interfaces (card images, layout). Ideas: above N nodes, start with one edge per Zone and Zones folded, or draw
the diagram on a click ("Draw diagram, 1 432 Interfaces").

## Acceptance

- Opening Per source on mission3k shows the pane in under 0.5 s; the full diagram stays available.
