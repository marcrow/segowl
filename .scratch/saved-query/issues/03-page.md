# Saved Queries: file, engine and page

Status: ready-for-agent
Blocked by: 02
Spec: ../spec.md (UI)
Type: task

## What

Follows the validated prototype, variant A (branch `prototype/saved-query`) and the spec's UI section.

- `saved_queries.ini` in the Mission folder (configparser, one section per query: `condition = …`), loaded and saved
  like `automations.ini`; read-only on observations and tags (derived tags from Automations are visible to queries).
- API: list, save, run (condition → matches + diagram model: Sources, Interfaces, flows with worst Flow Policy
  status, the matched Machines' other Interfaces), errors with the message the input shows.
- Page "Saved Queries" (nav between Flow Policy and Report): sidebar Kit / Mission, condition on top with the
  Automations editor (highlighting, autocomplete), live run (debounced, last valid diagram kept), Save as… modal
  (`.mback`, portable or Mission only), Update / Saved ✓, counts line, Source toggles, "other Interfaces" switch,
  Interface detail on click, matches table with hover highlighting.
- Diagram: `report_graph.js` gains a several-Sources shape (Sources on one side, Zone frames); its right-click options
  (arrangement, ports on links or blocks) and remembered settings apply. Offline, no CDN.

## Acceptance

- A saved query reloads after restarting the app; hand edits to `saved_queries.ini` show on reload.
- Running a query changes no file.
- Overview (`segowl/assets/overview.html`) mentions the tab.
