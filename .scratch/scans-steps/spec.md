# Scans page: "Commands for Source" in step 1 overlaps step 2

Status: resolved

Feedback from the user's test of the `report-perf` branch on `mission-lab`, 2026-11-30.

## Problem

Step 1 "Build the scan" ends with "Commands for Source" (a Source picker and its nmap commands), which is what step 2 "Run it from each Source" is about.

## Decision (prototype verdict, `test-feedback/issues/01-prototype.md`, variant B)

- Step ① picks the profile from cards (name, description, TCP / TCP+UDP badge, port counts) and builds it; it shows no command and no Source picker. A line says the commands are in ②.
- Step ②: clicking a Source's cell opens a drawer: Source, profile and badge, targets, the command, ⬇ Script, Copy command, Add files…. The column headers carry the profile badges.
- Include UDP: see `admin-ports-udp/issues/03-toggle-visible.md`.

## Acceptance

- No "Commands for Source" in ①; every command is reachable from ②'s cells.
- The drawer closes with ✕, Esc or a click outside; a modified, unsaved profile still offers no script (app-navigation 06).

## Notes

- Present since app-navigation 06 (2026-11-04), not added by this branch.
- Options: keep a preview for one example Source in step 1 (no picker), and move per-Source commands to step 2's rows.

## Comments

2026-11-30, after implementation, the user: keep copying the command in step ①, without the Source picker. Step ① shows the command for any Source (`<source>` placeholder) with ⧉ Copy command; per-Source commands and scripts stay in ②'s drawer.
