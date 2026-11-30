# Rename a Zone and rewrite its references

Status: done
Blocked by: –
Spec: ../spec.md
Type: task

## What

- Rename action on a Zone in the inventory editor; server rewrites zones, inventory, Flow Policy and Automation conditions under the Mission lock.

## Acceptance

- After renaming `T1` → `tier1`, the report is identical except for the name.
- Renaming to an existing Zone name is refused with a clear message; no file changed.
- An Automation condition `zone = T1` becomes `zone = tier1`; a Machine or tag literally named `T1` is untouched.

## Comments

- Done. The rename gesture already existed (double-click in the Zones list, `Mission.rename`); added: the server
  refuses an existing Zone name before writing anything, every new text is computed before the first write, and
  `automations.ini` conditions (`automations.rename_in_condition`, position-aware tokens) and `scan_targeting.csv`
  (it does store Zones per profile, contrary to the spec's note) follow. A Machine rename rewrites `machine = …`
  conditions the same way. The Zone fields live in `automations.ZONE_FIELDS` (saved-query adds `from`).

2026-11-30 user test: double-clicking a Zone did nothing. Cause (present since inventory ticket 03, 2026-11-03): each click re-rendered the Zone list, so the dblclick landed on a detached `li` and its input was never shown. Fix: the 2nd click of a double-click (`e.detail > 1`) no longer re-renders. Checked in the browser on a copy of `mission-lab`: fails without the fix, input shown and `dmz` → `dmz2` written with it. A visible rename affordance is traced in `inventory-context-menu`.
