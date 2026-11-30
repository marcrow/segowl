# Richer lab data to try Pivots, Saved Queries and Automations

Status: needs-triage

Feedback from the user's test of the `report-perf` branch on `mission-lab`, 2026-11-30.

## Idea

`mission-lab` does not exercise the recent features well: Add data (Machines spanning Zones, admin ports across Zones, Undeclared Flows, custom Saved Queries and Automations) so every feature has something to show.

## Notes for triage

- `mission-lab/` is git-ignored (`mission*/`): decide whether this becomes a shipped demo Mission.
- The "Pivots not shown" remark was a missing toggle, not a bug: see `report-other-interfaces`.
