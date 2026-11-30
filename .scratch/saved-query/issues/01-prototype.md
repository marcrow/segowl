# Prototype the Saved Query page

Status: resolved
Blocked by: –
Spec: ../spec.md
Type: prototype

## Question

What does a useful live diagram look like for a query (layout, how many nodes before it gets unreadable, how saved queries are listed and run)? Validated by the user before the implementation tickets are written.

## Answer

Prototype: branch `prototype/saved-query` (commit 184075d), `.scratch/saved-query/prototype.html`, open it from file://
(`?variant=A|B|C`, `?size=small|large`).

Verdict (user, 2026-11-27): **variant A** (one diagram, saved queries in a sidebar, condition on top), with:
- the report diagrams' format options (arrangement, ports on links or on blocks);
- from B: choosing the Sources, several at once (toggles, a view filter);
- from C: the matches table with hover highlighting (open by default); the editor stays on top, never in a side column;
- Port Groups in conditions (`port = @admin`);
- the matched Machines' other Interfaces shown grey, so a Zone-restricted pivot query still shows the other Zones;
- the language additions `not`, `source`, `from`, `policy`, `cross`, `pivot`, for Automations too.

Readability: with `state = open` the small and large Missions stay readable; the ceiling is the query without a state
filter under `-Pn` (250 Interfaces × every Source), which the guide must warn about.

Settled: `has()` keeps its meaning (selects Machines, keeps all their observations); the guide explains choosing what
to draw outside `has()` and putting `source` inside it.

Rejected: B (per-Source diagrams), C (folded Zones, side editor).
