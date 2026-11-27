# Condition language: not, Port Groups, Source, Flow Policy, cross, pivot

Status: done
Blocked by: –
Spec: ../spec.md (Language additions)
Type: task

## What

One language for Automations and Saved Queries (`segowl/automations.py`).

- Boolean fields (`cross`, `pivot`) take `true` or `false`.
- `not <term>`: negation of a comparison, `has(…)` or a parenthesised group.
- `port = @group` / `port != @group`: membership in a Port Group (Mission `port_groups.csv` over the shipped one);
  `udp:` entries match protocol udp, others tcp; a grouped observation (`port` 0, a range) matches when its range meets
  the group. Unknown group: error naming the known groups.
- New observation fields, filled by `extract_observations` (or a step after it that has the inventory and Flow Policy):
  `source` (Source name or IP), `from` (Source's Zone), `policy` (`allow`/`deny`/`undeclared` for OPEN, empty
  otherwise, same verdict as the report), `cross` (`true`/`false`), `pivot` (`true` on OPEN observations of a Pivot Machine,
  same computation as the report's Pivot Machines; resolved Machines once machine-names 03 lands).
- Portability: `source` and `from` make a condition non-portable, like `zone` and `machine`.
- Automations page: highlighting and autocomplete know the new words (fields, values, `@groups`, `not`).
- Errors name the offending word, as today.

## Acceptance

- Tests: `not has(…)`, `not (a or b)`, `port = @admin` on tcp/udp/grouped observations, each new field, portability,
  unknown group / value errors; existing Automation tests unchanged.
- `docs/guide/automations.md`: fields table, operators, Port Groups, `not`; GLOSSARY Automation entry lists the fields.

## Comments

- Done. `parse_condition(text, groups)`: `@group` checked against the Port Groups given (`load_automations` takes the
  `port_groups.csv` beside the file over the shipped ones; None leaves them unchecked, enough for `fields_used`).
  `extract_observations(inv, scans, policy)` fills `source_names`, `from`, `cross`, `policy`, `pivot` and keeps the
  ranges of grouped observations. For Automations, `policy` and `pivot` are computed on the raw observations (before
  exclusions, as the tag phase runs); Saved Queries (03) evaluate on the observations left after exclusions.
  Renaming a Mission Port Group rewrites `port = @old` in automations.ini; a Zone / Machine rename rewrites `from` /
  `source` too. The editor (highlighting, autocomplete) moved to `cond_editor.js`, shared with the Saved Queries page.
