# Saved Queries: help on the field chips, when to use `has`

Status: needs-triage

Feedback from the user's test of the `report-perf` branch on `mission-lab`, 2026-11-30.

## Problem

- The condition language reads well, but when to wrap a test in `has(...)` is not obvious.
- The field chips listed under the condition input (the "insert" line) say nothing on hover.

## Idea

Hover a chip: a short help (what the field matches, its values, one example). Say on the `has` chip, and in the guide, when `has` is needed vs a plain test.

## Notes for triage

- Same chips/autocomplete as the Automations editor (`cond_editor.js`): the help serves both pages.
