# machine_names.csv: read it and resolve names to Machines

Status: ready-for-agent
Blocked by: –
Spec: ../spec.md
Type: task

## What

- Read `machine_names.csv` (absent = no joins) with `csvfile.rows`; kinds `prefix`, `suffix`, `same-machine`, `different-machines`; unknown kind or missing value → error with the line number.
- Resolve every inventory name to a Machine name following the spec's rules (case and domain ignored, repeated affix stripping, never empty, stem naming, transitive `same-machine`, `different-machines` wins by cutting only that pair's affix join (`web-bck` still joins `web`), a lone affixed name renamed after its stem, contradiction → error naming the lines).
- Expose, per Machine, its real names and why they are joined (affix / manual line).
- Writer used by the app keeps comments and unknown lines in place and writes the help header when it creates the file.

## Acceptance

- Unit tests cover: suffix, prefix, both on one name, chained affixes, stem absent from the inventory, case/FQDN, transitive join, `different-machines` beating an affix (and a third name with the same stem still joining), a lone affixed name, contradiction error, name equal to an affix.
