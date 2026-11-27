# Filter by Machine Tag in the inventory and the report

Status: needs-triage (UI: short prototype or validation on the first ticket)

Vocabulary: `GLOSSARY.md` (Machine Tag, Automation).

## Goal

Narrow the inventory and every report view to the Machines carrying a set of Machine Tags.

## Constraints

- Several tags combine with AND.
- Manual and derived tags both count (derived ones from Automations, read-only).
- Same gesture and look in the app inventory and in the report; the report stays offline.
- Today: only Scan Profile targeting filters by tag (`app_profiles.js`); the inventory only edits tags.
- Docs: `docs/guide/report.md`, the inventory section of the guide, Overview.

## Tickets

01 inventory, 02 report.
