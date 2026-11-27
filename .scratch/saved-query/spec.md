# Saved Query: type a condition, see the diagram live

Status: needs-triage (prototype first: ticket 01)

Vocabulary: `GLOSSARY.md` (Saved Query, Automation, Auditor Kit, Source, Interface).

## Goal

A page where the auditor types a condition, in the Automation language, and immediately sees a diagram of the matching observations (Sources, Interfaces, flows); useful conditions are saved and reused.

## Constraints

- Read-only: changes neither tags nor observations.
- Selects port observations (not Machines); the diagram shows the Sources, Interfaces and flows of the matches.
- Saved in the Mission folder (plain text, ADR 0003); a Saved Query whose condition names no Zone or Machine is portable and may live in the Auditor Kit, same rule as Automations.
- The shipped kit carries a few base queries (e.g. admin ports open across Zones, Undeclared Flows, Pivot Machines).
- Same editor affordances as the Automations page (autocomplete, Test); reuses the report's diagram library (Cytoscape, ADR 0005).
- Docs: guide page with use cases; Overview.

## Tickets

01 prototype, then engine + page, kit queries, guide (to be cut after the prototype).
