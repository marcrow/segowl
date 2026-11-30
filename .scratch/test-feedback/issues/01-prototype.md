# Prototype: the three screens of the 2026-11-30 test feedback

Status: ready-for-human

One grouped prototype (decided with the user, 2026-11-30) for the feedback that changes a screen. Small items are coded without a prototype (saved-query 07, report-other-interfaces, lab-data).

Prototype: `.scratch/test-feedback/prototype.html` on branch `prototype/test-feedback`. Opens from file:// (no server); `?screen=queries|inventory|scans`, `?variant=A|B|C`, bottom bar or ← → to switch.

## Questions

| Screen | Ticket | A | B | C |
|---|---|---|---|---|
| Saved Queries | `saved-query/issues/06-sources-layout.md` | Sources as free nodes, no frame | each Source inside its real Zone frame (Zones once, flows between frames) | Source Zone frames on the left ("audit · from"…), target Zones on the right |
| Inventory | `inventory-context-menu/spec.md` | short menu + flyout sub-menus on hover · ✎ on hover of a Zone | menu → one dialog per action · ⋯ menu on a Zone (and right-click) | the menu turns into the action (← Actions) · clicking a Zone shows a Zone bar (✎ Rename, Delete) above the grid |
| Scans | `scans-steps/spec.md`, `admin-ports-udp/issues/03-toggle-visible.md` | ① example command (no Source picker), per-Source command in ② (⌘ Command row) · TCP only / TCP + UDP segmented control | profile cards with TCP / TCP+UDP badges, no command in ① · big Include UDP switch · ② cell opens a drawer (command, script, add files) | profile tabs with badges, UDP as a chip in the command line · ② shows a command column |

Saved Queries also has an edge style switch in the bottom bar (curved / right-angle, today's). Port labels are on the target Interfaces; hovering a Source shows only its flows and their ports.

## Verdict

(to fill after the user clicks through)
