# Saved Queries diagram: Sources out of the shared "Sources" frame

Status: done

Feedback from the user's test of the `report-perf` branch on `mission-lab`, 2026-11-30.

## Problem

Every Source sits in one "Sources" frame on the left, so all their flows leave from the same place and overlap. No other diagram of SegOWL groups Sources this way.

## Decision (prototype verdict, `test-feedback/issues/01-prototype.md`)

- Default: each Source inside its real Zone frame (prototype variant B). A Zone is drawn once; a Source that is also a target is one node, marked as a Source; flows go between frames.
- Option in the diagram's Options panel: "Sources: in their Zone / apart" (apart = variant A, free Source nodes, no frame). Remembered with the other diagram options.
- The Options panel must be findable on this page (the user did not see it).

## Acceptance

- `mission-lab`, `port = @admin and cross`, all Sources on: no "Sources" frame; `auditor` and `fw-01` (10.10.0.254) are in `audit`, `jump-dmz` and `fw-01` (10.20.0.254) in `dmz`, `bastion-01` in `admin`.
- Switching the option to "apart" draws the Sources as free nodes; the choice survives a reload.
- Turning a Source off removes its flows; a Source that is also a matched target stays drawn as a target.

## Options considered (user's words)

- A: take the Sources out of any frame (one node each).
- B: put each Source in its own Zone frame (`auditor` in `audit`, `jump-dmz` in `dmz`…).

## Notes for triage

- UI choice: prototype both on the `mission-lab` data (the validated variant A of 01-prototype is what changes).
- A multi-homed Source (`fw-01` in `audit` and `dmz`) is one Source per Interface: with B it appears in two frames.
- With B a Source and its targets can share a frame (flow inside a Zone).

## Comments

2026-11-30, implemented in `report_graph.js` (option `srcs`, `zone` by default, remembered in `segowl.graph`):
"in their Zone" draws no centre, each Source in its Zone frame (class `src`: dark border), the Zones on a ring
(the "Zones around" layout without a centre; straight edges across its empty middle), the Layout picker hidden.
"Apart" is today's centre with its "Sources" frame made invisible. The Options summary on this page reads
"⚙ Options: Sources in their Zone or apart, …" on a tinted bar so it is found. Checked on `mission-lab` with
`port = @admin and cross = true` (the ticket's `cross` alone is not valid: `cross = true`).

Review follow-up: with one edge per Zone, a flow inside a Source's own Zone keeps its node edge; a Source matching
its own IP draws no loop (the table lists it); port tags point to the Source of their first flow. Known, left as is:
in Zone mode the layout is always the ring (no other layout places Zones without a centre); unticking a Zone hides
its Sources and their flows too.
