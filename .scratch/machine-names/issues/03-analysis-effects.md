# Apply joined Machines throughout the analysis

Status: ready-for-agent
Blocked by: 02
Spec: ../spec.md
Type: task

## What

- Machine-level computations use the resolved Machine: Pivot Machines, Self, Machine Tags (union of every name's tags, manual and derived), Flow Policy lines naming any real name.
- Automation conditions: the Machine field matches the shown name and every real name.

## Acceptance

- `srv001` (Zone A) + `srv001-adm` (Zone B) reached OPEN from a Source in Zone A → listed as a Pivot Machine.
- A Source on `srv001` excludes `srv001-adm`'s Interfaces from its own Scans.
- Without `machine_names.csv`, the report is byte-identical to today's.
