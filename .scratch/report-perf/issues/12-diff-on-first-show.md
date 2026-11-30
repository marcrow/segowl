# Run the Diff when its tab is first shown, not in the background build

Status: needs-triage
Blocked by: –
Spec: ../spec.md
Type: task

## What

06 builds the tabs in the background after the first paint; building the Diff tab also runs `runDiff()`: ~0.7 s on
mission3k, one long task during which the page does not answer. Running it on the tab's first show (or in idle
slices) keeps the page responsive while the tabs build.

## Acceptance

- No long task (> 200 ms) from the background build on mission3k; the Diff shows its result when opened.
