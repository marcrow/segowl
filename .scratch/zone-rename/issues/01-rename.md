# Rename a Zone and rewrite its references

Status: ready-for-agent
Blocked by: –
Spec: ../spec.md
Type: task

## What

- Rename action on a Zone in the inventory editor; server rewrites zones, inventory, Flow Policy and Automation conditions under the Mission lock.

## Acceptance

- After renaming `T1` → `tier1`, the report is identical except for the name.
- Renaming to an existing Zone name is refused with a clear message; no file changed.
- An Automation condition `zone = T1` becomes `zone = tier1`; a Machine or tag literally named `T1` is untouched.
