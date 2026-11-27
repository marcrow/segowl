# Build Per target and Per source panes on demand

Status: done
Blocked by: 01, 02
Spec: ../spec.md
Type: task

## What

- Instead of rendering every Machine pane hidden in the DOM, embed one compact JSON per Machine (and per Source) and build the selected pane when it is opened, the way the Diff tab already does (`#diff-data` + `runDiff()`).
- Same for the port-detail rows of the Per source tables.
- Decision taken with the user: the report may require JavaScript for these tabs (it already does for diagrams and Diff).

## Acceptance

- Opening a pane shows exactly what it showed before (tables, diagram, toggles such as "Show exclusions").
- On a ~3 000-Interface Mission, the report loads in under 2 s in Chrome (was 5.9–14.5 s).
- Still one offline file.

## Comments

- Done, as inert HTML (the user's choice; the data + JS option is ticket 05). Panes and port-detail rows built when opened. With 06 + 07 + 08: first tab in ~1.9 s (DCL) / 2.2 s (load) in headless Chrome, was 10.3 s; accepted by the user ("2 s on voluminous data is fine").
