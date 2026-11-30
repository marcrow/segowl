# Inventory: readable right-click menu, findable Zone rename

Status: ready-for-agent

Feedback from the user's test of the `report-perf` branch on `mission-lab`, 2026-11-30.

## Problems

- Right-click on a row shows Separate/Join and every tag in one menu: unreadable. Wanted: right-click = a short list of actions; a click on an action opens it (join search, tags…).
- Zone rename (zone-rename 01) is a double-click on the Zone name in the side list: the user did not find it. Needs a visible affordance (✎ on hover, or an action in a Zone menu).

## Decision (prototype verdict, `test-feedback/issues/01-prototype.md`, variant C)

- Right-click a row: a short menu (header: name · IP · Machine) with Join to a Machine…, Separate from <Machine> (only when joined), Tags…, Move to Zone…, Copy IP, Delete row.
- Clicking an action with a choice turns the menu into that action's panel (join search, tag checklist + new tag, Zone list) with "← Actions" to go back. The grid stays visible and usable beside it. Direct actions (Separate, Copy IP, Delete row) run at once, with a toast and Ctrl+Z as today.
- Zone rename: clicking a Zone in the list shows a Zone bar above the grid (colour, name, Interface count, ✎ Rename, ✕ Delete when unused, All Zones). Rename edits the name in the bar; refusal and rewriting as zone-rename 01. Double-click in the list keeps working.

## Acceptance

- The tags no longer show in the first menu; choosing Tags… replaces the menu with the checklist; Esc or a click outside closes it.
- Selecting a Zone shows its bar; ✎ Rename then Enter renames it everywhere; renaming onto an existing Zone is refused.

## Notes

- New UI: prototype (process: spec, prototype, verdict, then code).
- Code: `segowl/assets/app_inventory.js` (context menu; Zone list `li.ondblclick` ~line 93).
