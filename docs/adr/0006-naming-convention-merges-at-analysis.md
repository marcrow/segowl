# Machines are joined at analysis time, the inventory keeps every real name

A device often carries one name per network (`srv001`, `srv001-adm`, `srv001-bck`), so the inventory shows several Machines and the Pivot Machine they really are goes unnoticed. We join such names when the report is computed, from a plain-text file in the Mission folder (Naming Conventions, plus pairs the auditor joins or separates by hand), instead of renaming Interfaces in `inventory.csv`. Renaming would be simpler, but it erases the names the client actually uses, which the report must show to stay verifiable, and it cannot be undone once the auditor finds that a convention over-matched. The joined Machines are derived like derived Machine Tags: recomputed from the files on every generation, never written back ([0003](0003-mission-folder-is-the-only-state.md)).

## Consequences

- Machine Tags of the joined names add up; Self, Pivot Machine detection and Flow Policy lines naming any of the names apply to the whole Machine.
- Renaming in the inventory stays a valid way to merge; the two coexist.
