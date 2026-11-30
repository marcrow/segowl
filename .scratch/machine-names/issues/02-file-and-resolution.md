# machine_names.csv: read it and resolve names to Machines

Status: done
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

## Comments

Done in `segowl/machine_names.py`, tests in `tests/test_machine_names.py`. For the next tickets:
- `parse(text) -> (Rules, errors)` and `resolve(rules, names) -> Resolution` are pure, for the app's preview (05); `load(path, names)` exits on an invalid file, like the other loaders (03).
- `Resolution.machine_of`: real inventory name -> Machine name; `machines[name].names`: real name -> why ("" bears the name, "suffix -adm", "same-machine, line 4", "kept apart, line 7"); `joined`: the Machines a rule made; `errors`: contradictions naming the lines.
- Untouched names keep their exact spelling, joined Machines are shown normalised (lower case, no domain). Without the file, `load` maps every name to itself (03: byte-identical report).
- Writer: `add_line` (a new file starts with `HEADER`), `remove_lines`; line level, comments and unknown lines kept.
- If both names of a `different-machines` line carry affixes of the same stem (`srv001-adm;srv001-bck`), both stay apart from the stem.
