# Cache parsed Scans across regenerations and the inventory API

Status: needs-triage
Blocked by: –
Spec: ../spec.md
Type: task

## What

- A module-level cache of parsed Scans keyed by `(path, mtime_ns, size)`, shared by `Mission.refresh` and `Mission._derived_tags` (`app.py:662`), which today re-parses every Scan on each `GET /api/inventory` (4.9 s on a dense 3 000-Interface Mission).
- Also seen, minor: `analyze` builds the matrix twice when `automations.ini` exists (`analysis.py:381`, `384`).

## Acceptance

- Opening the Inventory page twice parses the Scans once.
