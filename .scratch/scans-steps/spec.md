# Scans page: "Commands for Source" in step 1 overlaps step 2

Status: needs-triage

Feedback from the user's test of the `report-perf` branch on `mission-lab`, 2026-11-30.

## Problem

Step 1 "Build the scan" ends with "Commands for Source" (a Source picker and its nmap commands), which is what step 2 "Run it from each Source" is about.

## Notes for triage

- Present since app-navigation 06 (2026-11-04), not added by this branch.
- Options: keep a preview for one example Source in step 1 (no picker), and move per-Source commands to step 2's rows.
