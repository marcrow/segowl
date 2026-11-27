# Guide: Saved Queries

Status: ready-for-agent
Blocked by: 03, 04
Spec: ../spec.md
Type: task

## What

- `docs/guide/saved-queries.md` (mkdocs nav): use cases (find a Finding's Machines, check a hypothesis before
  writing an Automation, prepare a report figure), the page, saving and the kit.
- Writing conditions for a diagram: `has()` selects Machines and keeps all their observations, so choose what to draw
  outside it (`… and port = 3389 and state = open`) and put `source` inside it for "seen from this Source"; `not`;
  Port Groups; the `-Pn` trap (no `state` filter matches every tested Interface).
- Overview page and `docs/guide/automations.md` cross-links.
