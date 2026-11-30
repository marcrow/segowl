# Saved Queries

Type a condition and watch its diagram build as you type: the Sources, the Interfaces and the flows it matches.
Keep the useful ones. A Saved Query is **read-only**: it changes no tag, no observation and no file of the Mission
except `saved_queries.ini`, and only when you save one.

**Saved Queries** sits between Flow Policy and Report in the menu. The conditions use the
[Automations language](automations.md#writing-a-condition).

## What it is for

- **Find the Machines behind a Finding.** `state = open and policy = deny` draws every denied flow, coloured red,
  from the Sources that saw it. Click an Interface to see its Machine, its other Zones, its tags and every
  matching observation.
- **Check a hypothesis before writing an Automation.** Before tagging `probably-windows`, type
  `(port = 445 or port = 3389) and state = open` and see which Machines it would tag. Writing the Automation is
  then a copy-paste.
- **Prepare a figure for the report.** `port = @admin and state = open and cross = true` from the users' Source:
  turn the other Sources off, pick an arrangement (right-click a Zone), **Export PNG**.

## The page

- **Left**: the queries **From the Auditor Kit** (the shipped base queries and those your kit brings), then
  **This Mission**'s. A click loads the condition and runs it. **+ New query** starts again from empty.
- **Top**: the condition, with the same highlighting and autocomplete as the Automations editor; the words under
  it (fields, `has(…)`, `not`, the Port Groups) are inserted at the cursor. The diagram follows the typing. An
  invalid condition is outlined red with the reason; the diagram keeps the last valid result.
- **The counts**: observations matched, Interfaces, nodes and flows drawn, and the Flow Policy colours.
- **Sources**: one toggle per Source with the number of Interfaces it reaches in the matches, several on at once.
  This is a view filter, not saved with the query: to keep "from this Source" in a query, write `source = …`.
- **Show the matched Machines' other Interfaces** (on by default): the other Interfaces of the matched Machines are
  drawn grey, so `zone = admin and pivot = true` still shows the other Zones a Pivot Machine leads to.
- **The diagram**: each Source in its own Zone frame (marked with a dark border), next to the Interfaces of that
  Zone; a Source that is also a matched target is one node. Each flow is coloured by its worst Flow Policy status
  (red denied, amber undeclared, green allowed); a flow with no open port matched is grey and dashed.
  **⚙ Options** above the diagram: **Sources in their Zone or apart** (apart: the Sources in a column of their own,
  the Zones beside them), then the report's options: ports in the nodes or on the edges, one edge per Interface or
  per Zone, arrangement; right-click a Zone to arrange it. They are remembered the same way.
- **Matches**: the table of the observations under the diagram, following the Source toggles. Hovering a row
  highlights its flow.

A query sees the observations as the report does: **after** the exclusion Automations, with the derived tags.

## Writing a condition for a diagram

`has(…)` selects **Machines** and keeps **all** their observations: `has(port = 3389 and state = open)` alone
draws every observation of those Machines, closed and filtered ports included. Choose what to draw **outside**
`has()`:

```
has(port = 3389 and state = open) and port = 3389 and state = open
```

"Seen from one Source" goes **inside** `has()`, and again outside it to draw only that Source's flows:

```
has(source = pc-users and port = 3389 and state = open)
  and not has(source = pc-users and port = 22 and state = open)
  and source = pc-users and port = 3389 and state = open
```

`not` negates the term after it: `not has(port = 22 and state = open)` keeps the Machines with no SSH open.
`port = @admin` uses a Port Group, the Mission's or the shipped one.

!!! warning "Always say which state"
    Under `-Pn`, every tested port of every Interface is an observation. A condition without a `state` term, such
    as `zone = servers`, matches every Interface every Source tested: hundreds of nodes, unreadable. Add
    `state = open` (or the state you are after).

## Saving and the kit

**Save as…** names the query and says whether it is **portable**: a condition that names no Zone, Machine or
Source (`zone`, `machine`, `source`, `from`) can go to the [Auditor Kit](auditor-kit.md) and serve on every Mission.
A loaded query you edited offers **Update “name”**; an unchanged one shows **Saved ✓**. Queries are stored in the
Mission folder:

```ini
[RDP open from Users]
condition = from = users and port = 3389 and state = open
```

Edit the file by hand if you like (to delete a query, remove its section): the page reads it on every load.
Renaming a Zone, a Machine or a Port Group rewrites the queries naming it. "Save as a kit" keeps the portable
queries; applying a kit adds the queries the Mission has none of that name for.

The shipped kit brings base queries: admin ports open across Zones, Undeclared Flows, open but denied (Findings),
Pivot Machines, SMB and RDP open on one Machine.
