# Inventory: readable right-click menu, findable Zone rename

Status: needs-triage

Feedback from the user's test of the `report-perf` branch on `mission-lab`, 2026-11-30.

## Problems

- Right-click on a row shows Separate/Join and every tag in one menu: unreadable. Wanted: right-click = a short list of actions; a click on an action opens it (join search, tags…).
- Zone rename (zone-rename 01) is a double-click on the Zone name in the side list: the user did not find it. Needs a visible affordance (✎ on hover, or an action in a Zone menu).

## Notes for triage

- New UI: prototype (process: spec, prototype, verdict, then code).
- Code: `segowl/assets/app_inventory.js` (context menu; Zone list `li.ondblclick` ~line 93).
