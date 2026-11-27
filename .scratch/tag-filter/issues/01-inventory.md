# Tag filter in the inventory

Status: ready-for-agent
Blocked by: –
Spec: ../spec.md
Type: task

## What

- `#tag` token field with autocomplete (counts per tag under the current selection, 0 greyed), AND, as the spec's UI
  section (variant C, branch `prototype/tag-filter`); combines with the Zone list and the search.
- Count "n of m Interfaces shown", notice with "Show all", matching tags highlighted in the grid.
- Multi-tag filter (AND) over manual + derived tags in the inventory grid, with the existing tag autocomplete.

## Acceptance

- Selecting `windows` + `admin` shows only Interfaces of Machines carrying both, derived tags included.
- Docs: the inventory section of the guide, Overview (`segowl/assets/overview.html`).
