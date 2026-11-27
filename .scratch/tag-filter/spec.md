# Filter by Machine Tag in the inventory and the report

Status: ready-for-agent (prototype validated: ticket 00, variant C)

Vocabulary: `GLOSSARY.md` (Machine Tag, Automation).

## Goal

Narrow the inventory and every report view to the Machines carrying a set of Machine Tags.

## Constraints

- Several tags combine with AND.
- Manual and derived tags both count (derived ones from Automations, read-only).
- Same gesture and look in the app inventory and in the report; the report stays offline.
- Today: only Scan Profile targeting filters by tag (`app_profiles.js`); the inventory only edits tags.
- Docs: `docs/guide/report.md`, the inventory section of the guide, Overview.

## UI (validated: prototype variant C, branch `prototype/tag-filter`)

- One component in the app Inventory and the report: a "Machine Tags" field taking `#tag` tokens. Typing (with or
  without `#`) opens an autocomplete of the tags with the number of Machines each would leave under the current
  selection; a tag leaving 0 is greyed. Enter or Tab adds the highlighted tag, ✕ or Backspace on an empty field removes
  one, Esc closes. Derived tags keep their look (green, dashed, italic).
- Several tags combine with **AND** only.
- Active filter: the field is outlined, a notice says what is shown ("Showing the Interfaces of 2 Machines tagged
  windows + admin") with "Show all"; matching tags are highlighted in the rows.
- Inventory: under the toolbar; combines with the Zone list and the search; the count reads "2 of 34 Interfaces
  shown"; editing works on what is shown.
- Report: in the sticky top bar under the Port Group bar, "applies to every tab"; the bar's underline shows it is on
  (both colours with a Port Group). Tags narrow the flow **targets**. Tab counts read "n of m"; Per target, Pivot
  Machines and Findings drop rows; Per source keeps each Source's tagged targets and hides a Source with none; the Zone
  matrix and the global diagram are recounted ("2 of 9"); Scans and Diff are not narrowed and say so. Not remembered:
  reopening the file shows everything.

## Tickets

- 00 prototype (resolved)
- 01 inventory
- 02 report (blocked by 01)
