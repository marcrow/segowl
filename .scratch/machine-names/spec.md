# Machine names: join one device's names into one Machine

Status: needs-triage (prototype first: ticket 01)

Vocabulary: `GLOSSARY.md` (Machine, Naming Convention, Interface, Pivot Machine, Self, Machine Tag). Decision: `docs/adr/0006-naming-convention-merges-at-analysis.md`. Supersedes the "rule" part of `.scratch/machine-identity/` (the probabilistic suggestion stays there, needs-triage).

## Problem

A device often carries one name per network (`srv001`, `srv001-adm`, `srv001-bck`), typically when the inventory comes from reverse DNS or a DNS zone transfer. The inventory then shows several Machines, and the Pivot Machine the device really is goes unnoticed. Optional for the auditor, but it is what makes Pivot detection honest.

## Goal

The auditor declares, in a plain-text file of the Mission folder, which names are one Machine, sees the effect live, and fixes a wrong join in one gesture, in the app or with `sed`/`grep`.

## The file: `machine_names.csv`

`;`-separated, `#` comments, created by the app with a commented help header:

```
# Which inventory names are one Machine. Guide: docs/guide/machine-names.md
#   suffix;-adm                        srv001-adm is srv001
#   prefix;adm-                        adm-srv001 is srv001
#   same-machine;srv001;old-box-17     one Machine, shown as srv001
#   different-machines;web;web-adm     two Machines, whatever the affixes say
kind;name;other
suffix;-adm
suffix;-bck
prefix;adm-
same-machine;srv001;old-box-17
different-machines;web;web-adm
```

## Rules (decided with the user)

- Names compared ignoring case and DNS domain (`SRV001.corp.local` = `srv001`).
- Affixes are stripped repeatedly (`srv001-adm-bck` → `srv001`); a name is never reduced to empty.
- Names sharing a stem are one Machine named after the stem, even if no Interface bears it (`srv001-adm` + `srv001-bck` → `srv001`).
- `same-machine` joins are transitive (A=B, B=C → one Machine), shown under the first name of the line.
- `different-machines` beats any affix, and cuts only the affix join of that pair: with `web`, `web-adm`, `web-bck` and `different-machines;web;web-adm`, `web-adm` stays its own Machine and `web-bck` still joins `web`. A `different-machines` contradicting `same-machine` lines is a load error naming the lines.
- A single name carrying a declared affix is renamed after its stem even when no other name shares it (`srv003-adm` alone → Machine `srv003`).
- No special case: whatever a declared suffix joins (a host and its `-ilo` BMC included) is one Machine; to keep them apart, don't declare the suffix.
- Effects of a join: Machine Tags of every name add up; the Machine field in Automation and Saved Query conditions matches the shown name and every real name; Self of a Source includes all joined Interfaces; Pivot Machine detection and Flow Policy lines naming any of the names apply to the whole Machine.
- Mission folder only (not in the Auditor Kit).
- The inventory file is never rewritten; joined Machines are recomputed on each generation (ADR 0006, 0003).

## UI

Validated prototype (variant A): branch `prototype/machine-names`, `.scratch/machine-names/prototype.html`.

- A dedicated "Machine names" tab, in the menu after "Inventory & Zones". Left: suffix and prefix chips (Enter adds, ✕ removes, each shows how many names it strips); the list of the `same-machine` ("Joined by hand") and `different-machines` ("Kept apart") rules, each with ✕ to remove it. No input fields for those two kinds: the gestures write them, a hint says where (join: right-click in Inventory; separate: here or in Inventory). Right: the live preview ("N Machines joined (on disk: M)", how many span several Zones, one card per joined Machine with its Zones, a "spans N Zones · Pivot candidate" badge, each name with why it is joined and a "Separate" button). Save / Discard; Save blocked while the draft does not load (errors name the lines). A help panel with the examples above. The file itself (on disk and the draft as a diff) is shown in this tab only.
- Unsaved changes are highlighted in amber: on the right the Machine cards and the name rows that change, on the left the affix chips and rules not yet on disk; a "Show only the unsaved changes (n)" switch.
- Leaving the tab with unsaved changes opens a modal (Stay / Leave without saving / Save and leave; click outside, Esc, ✕ = Stay). Closing the browser tab triggers the browser's own leave prompt (`beforeunload`).
- Inventory: right-click any cell of an Interface opens one menu: "Separate from <Machine>" when joined, "Join to a Machine…" (search over resolved Machines, stems no Interface bears included, arrows + Enter), then the tags. The gestures save immediately (like the rest of the inventory), undo with Ctrl+Z, and the toast says which line was written or removed. Join and Separate are inverses and never write a file that fails to load: joining a pair kept apart removes the `different-machines` line; separating a manual join removes its `same-machine` line(s), separating an affix join adds `different-machines`; separating the middle of a chain reports the other names it separates. A read-only "Machine" column shows the resolved Machine (pill, reason, Zone count); clicking it filters on that Machine; a "Joined Machines only" switch. A line above the grid counts the joins and links to the tab; the file is not shown in Inventory.
- Report: a joined Machine shows all its real names and what joined them (which affix / manual join); the report says how many joins were applied.

## Docs

New `docs/guide/machine-names.md` (use cases: srv001/-adm/-bck, BMC, `web-adm` false positive, chained joins, when it is worth it: reverse DNS / zone transfer); `docs/guide/mission-folder.md` lists the file; Overview mentions the tab.

## Tickets

01 prototype, 02 file + resolution, 03 analysis effects, 04 report, 05 tab, 06 inventory column/filter/right-click, 07 guide.
