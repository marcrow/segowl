# Include UDP: a more visible toggle

Status: needs-triage

Feedback from the user's test of the `report-perf` branch on `mission-lab`, 2026-11-30.

## Problem

"Include UDP" is a plain checkbox: it should be a clear, visible toggle. The user was surprised to see it on for `tcp-discover`.

## Notes for triage

- Expected behaviour: `mission-lab`'s `tcp-discover` names `udp:137`, `udp:138` and `@admin` (UDP 161, 623), and existing profiles keep UDP (spec constraint). The name says TCP, the content holds UDP.
- Idea: a TCP / TCP+UDP badge on each profile in the list, so the mismatch is visible before opening it.
