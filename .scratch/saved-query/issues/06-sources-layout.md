# Saved Queries diagram: Sources out of the shared "Sources" frame

Status: needs-triage

Feedback from the user's test of the `report-perf` branch on `mission-lab`, 2026-11-30.

## Problem

Every Source sits in one "Sources" frame on the left, so all their flows leave from the same place and overlap. No other diagram of SegOWL groups Sources this way.

## Options (user's words)

- A: take the Sources out of any frame (one node each).
- B: put each Source in its own Zone frame (`auditor` in `audit`, `jump-dmz` in `dmz`…).

## Notes for triage

- UI choice: prototype both on the `mission-lab` data (the validated variant A of 01-prototype is what changes).
- A multi-homed Source (`fw-01` in `audit` and `dmz`) is one Source per Interface: with B it appears in two frames.
- With B a Source and its targets can share a frame (flow inside a Zone).
