# Saved Queries diagram: how a Source node is marked

Status: done

Feedback from the user, 2026-11-30, after saved-query 06: the Source mark (dark 3px border, cream fill) is "not the
most aesthetic". Five looks to compare, then the chosen one is coded.

## Prototype

Branch `prototype/source-mark` (worktree `../nmap_matrice-proto`), on the real Saved Queries page with the Mission's
data: `uv run segowl serve <mission> --port 8018` from the worktree, then `/queries?variant=A..E`; bottom bar or ← →.

| Variant | Look |
|---|---|
| A | today: dark 3px border, cream fill |
| B | a navy band on top of the card: "▶ SOURCE" |
| C | a cyan bar on the left and a small "SOURCE" over the name |
| D | a soft cyan halo around the card, a ▶ before the name |
| E | inverted: a navy card with "SOURCE" in cyan, like the report's Source card |

Applies to both placements (in their Zone, apart).

## Verdict

2026-11-30, the user: **E**, the nicest, keeping the Machine's colour bar on the left instead of the cyan one.
Coded: a Source is a navy card, "SOURCE" in cyan over its name, the Machine's colour bar on the left (cyan when its
Machine has one Interface or the colour bar option is off), in both placements. Prototype kept on branch
`prototype/source-mark`.
