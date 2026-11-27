# Inventory: Machine column, filter, join and separate by right-click

Status: ready-for-agent
Blocked by: 02
Spec: ../spec.md
Type: task

## What

Follows the validated prototype (branch `prototype/machine-names`) and the spec's UI section.

- A read-only "Machine" column: resolved Machine as a pill, why it is joined, Zone count; clicking it filters on that Machine; "Joined Machines only" switch; filterable like the other columns.
- One right-click menu from any cell of an Interface (extends the tags menu, `app_inventory.js:370`, today opened on the tags column only): "Separate from <Machine>" when joined, "Join to a Machine…" (search over resolved Machines, stems included; arrows + Enter), then the tags.
- Join and Separate are inverses and never write a file that fails to load: join removes a `different-machines` line between the two, else writes `same-machine;<target>;<name>`; separate removes the name's `same-machine` lines, else writes `different-machines;<Machine>;<name>`; the toast names the line written/removed and the other names a chain split separates. Saved immediately, Ctrl+Z undoes.
- A line above the grid: "N Machines joined by machine_names.csv · K span several Zones · Machine names →". The file itself is not shown in Inventory.

## Acceptance

- Joining two rows updates the Machine column of both immediately.
- Follows the validated prototype.
