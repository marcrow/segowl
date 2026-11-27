# Saved Query: type a condition, see the diagram live

Status: ready-for-agent (prototype validated: ticket 01, variant A)

Vocabulary: `GLOSSARY.md` (Saved Query, Automation, Auditor Kit, Source, Interface).

## Goal

A page where the auditor types a condition, in the Automation language, and immediately sees a diagram of the matching observations (Sources, Interfaces, flows); useful conditions are saved and reused.

## Constraints

- Read-only: changes neither tags nor observations.
- Selects port observations (not Machines); the diagram shows the Sources, Interfaces and flows of the matches.
- Saved in the Mission folder (plain text, ADR 0003); a Saved Query whose condition names no Zone or Machine is portable and may live in the Auditor Kit, same rule as Automations.
- The shipped kit carries a few base queries (e.g. admin ports open across Zones, Undeclared Flows, Pivot Machines).
- Same editor affordances as the Automations page (autocomplete, highlighting); reuses the report's diagram library and its options (Cytoscape, ADR 0005).
- One condition language for Automations and Saved Queries: the additions below serve both.
- Docs: guide page with use cases; Overview.

## Language additions (validated with the prototype)

The base queries cannot be written with today's fields (`port`, `state`, `protocol`, `zone`, `machine`, `tag`;
`zone` is the Interface's Zone). Added, for Automations too:

| Addition | Meaning | Portable |
|---|---|---|
| `not` | negates the term after it: `not has(port = 22 and state = open)`, `not (…)` | yes |
| `port = @admin` | the port is in the Port Group (`port_groups.csv`, Mission or shipped); `udp:161` entries match protocol udp | yes |
| `source` | the Source, by name or IP | no |
| `from` | the Source's Zone | no |
| `policy` | `allow`, `deny` or `undeclared`: the Flow Policy verdict of an OPEN observation (empty otherwise) | yes |
| `cross` | `true` when the Interface is in another Zone than the Source | yes |
| `pivot` | `true` on an OPEN observation of a Pivot Machine (GLOSSARY) | yes |

`has()` is unchanged: it selects **Machines** (any of their observations, from any Source, matches the inner
condition) and keeps **all** their observations. What to draw is chosen by terms outside `has()`; "seen from one
Source" goes inside it: `has(source = pc-users and port = 3389 and state = open) and not has(source = pc-users and
port = 22 and state = open) and source = pc-users and port = 3389 and state = open`.

## UI (validated: prototype variant A, branch `prototype/saved-query`)

- Tab "Saved Queries" between "Flow Policy" and "Report".
- Left sidebar: the Saved Queries, "From the Auditor Kit" then "This Mission"; a click loads the condition and runs
  it; "+ New query".
- Top: the condition input across the page (not in a side column); fields and Port Groups listed under it, click
  inserts. The diagram follows the typing (debounced); an invalid condition is outlined red with the error, the
  diagram keeps the last valid result.
- "Save as…" opens a modal (name; says whether the query is portable, i.e. can go to the Auditor Kit). A loaded query
  that was edited offers "Update “name”"; an unchanged one shows "Saved ✓".
- Line of counts: observations, Interfaces, nodes and flows drawn; the Flow Policy legend.
- Source toggles above the diagram: one per Source with its Interface count, several on at once; a view filter,
  not saved with the query (to save it, write `source`).
- "Show the matched Machines' other Interfaces" (on by default): the other Interfaces of the matched Machines are
  drawn grey, tied to their Machine, so `zone = Admin and pivot = true` still shows where the Machine leads.
- One diagram: Sources on one side, Zone frames with their Interfaces, flows coloured by the worst Flow Policy
  status, non-open flows grey dashed, the Interfaces of one Machine tied. The report diagrams' options apply
  (right-click: arrangement, ports on the links or on the blocks), remembered the same way.
- Click an Interface: its detail (Machine, Zone, other Zones, tags, every observation per Source).
- Matches table under the diagram, open by default, following the Source toggles; hovering a row highlights its flow.
- Rejected: B (one diagram per Source, report shape; only its Source selection was kept, as toggles), C (Zones folded
  into one node, editor in a side column).

## Tickets

- 01 prototype (resolved)
- 02 language additions (`not`, `@group`, `source`, `from`, `policy`, `cross`, `pivot`), Automations included
- 03 Saved Queries engine, file and page (blocked by 02)
- 04 base queries in the shipped kit, kit save/apply (blocked by 03)
- 05 guide and Overview (blocked by 03, 04)
