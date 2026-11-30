# Full-screen mode for diagrams

Status: needs-triage

Idea raised by the user on 2026-11-30, while testing the `report-perf` branch; traced for later.

## Idea

A full-screen button on each diagram (flow graphs drawn by `segowl/assets/report_graph.js` in the report, and the graph on the Saved Queries page `segowl/assets/queries.html`), so a large Zone/Machine diagram can be read and explored on the whole screen instead of inside its card.

## Notes for triage

- Native `element.requestFullscreen()` covers it with no dependency; Échap exits natively (no custom modal needed). The report must stay offline/self-contained: nothing to add.
- Cytoscape must be told the container changed size: `cy.resize(); cy.fit()` on `fullscreenchange`, both entering and leaving.
- Decide the scope: report only, app only, or both (same JS helper if both).
