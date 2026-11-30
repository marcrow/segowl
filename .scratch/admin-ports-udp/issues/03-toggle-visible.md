# Include UDP: a more visible toggle

Status: ready-for-agent

Feedback from the user's test of the `report-perf` branch on `mission-lab`, 2026-11-30.

## Problem

"Include UDP" is a plain checkbox: it should be a clear, visible toggle. The user was surprised to see it on for `tcp-discover`.

## Decision (prototype verdict, `test-feedback/issues/01-prototype.md`, variant B)

- A large switch "Include UDP" with the profile's badge and one line saying why (named UDP ports, UDP of a Port Group, needs root) or what is dropped (runs without root with -sT).
- A TCP / TCP+UDP badge on each profile card in step ① and each profile column header in step ②.

## Acceptance

- `tcp-discover` of `mission-lab` shows TCP+UDP, and the line names udp:137, udp:138 and @admin.
- Turning the switch off shows TCP and the badge changes everywhere at once.

## Notes

- Expected behaviour: `mission-lab`'s `tcp-discover` names `udp:137`, `udp:138` and `@admin` (UDP 161, 623), and existing profiles keep UDP (spec constraint). The name says TCP, the content holds UDP.
- Idea: a TCP / TCP+UDP badge on each profile in the list, so the mismatch is visible before opening it.
