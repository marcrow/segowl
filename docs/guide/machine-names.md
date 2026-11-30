# Machine names

One device often carries one name per network: `srv001` on the LAN, `srv001-adm` on the admin network,
`srv001-bck` on the backup network. The inventory then holds three Machines, and the **Pivot Machine** the
device really is goes unnoticed: from the LAN you reach `srv001`, whose other Interfaces sit in two other
Zones.

`machine_names.csv` tells SegOWL which names are one Machine. The inventory keeps every real name; the analysis
and the report join them on each generation ([ADR 0006](../adr/0006-naming-convention-merges-at-analysis.md)).
Optional: without the file, nothing changes.

## When it is worth it

When the names come from **reverse DNS** or a **DNS zone transfer** (including
[Names from Scans](mission-folder.md#names-from-the-scans)): each network has its own record, so one device has one
name per network. A hand-written inventory that already gives one name per device does not need it.

## The file

In the Mission folder, `;`-separated, `#` starts a comment. The app creates it with this help header:

```
# Which inventory names are one Machine. Guide: docs/guide/machine-names.md
#   suffix;-adm                        srv001-adm is srv001
#   prefix;adm-                        adm-srv001 is srv001
#   same-machine;srv001;old-box-17     one Machine, shown as srv001
#   different-machines;web;web-adm     two Machines, whatever the affixes say
kind;name;other
suffix;-adm
suffix;-bck
```

| Line | Effect |
|---|---|
| `suffix;-adm` | A name ending in `-adm` is the name without it: `srv001-adm` is `srv001`. |
| `prefix;adm-` | A name starting with `adm-` is the name without it: `adm-srv002` is `srv002`. |
| `same-machine;A;B` | A and B are one Machine, shown as A. |
| `different-machines;A;B` | A and B stay two Machines, whatever the affixes say. |

Rules:

- Names are compared ignoring case and DNS domain: `SRV001.corp.local` is `srv001`.
- Affixes are stripped repeatedly: `srv004-adm-bck` is `srv004`. A name is never reduced to nothing.
- Names sharing a stem are one Machine named after the stem, even when no Interface bears it:
  `srv003-adm` + `srv003-bck` is Machine `srv003`. A lone `srv003-adm` is also shown as `srv003`.
- `same-machine` lines chain: A=B and B=C is one Machine, shown as the first name of its first line.
- `different-machines` cuts only that pair's affix join (see `web` below). Contradicting `same-machine`
  lines is an error naming the lines: the report refuses the file until it is fixed.

What a join changes: the Machine's tags add up; Self of a Source covers all its Interfaces; Pivot Machine
detection, Flow Policy lines and the Machine field of [Automation](automations.md) conditions treat every real
name as the whole Machine. The report shows each joined Machine's real names and what joined them
([Reading the report](report.md#the-tabs)).

## Use cases

**One server, three networks.** `srv001`, `srv001-adm`, `srv001-bck`, with `suffix;-adm` and `suffix;-bck`:
one Machine `srv001` spanning three Zones, a Pivot candidate.

**A BMC.** `suffix;-ilo` joins `srv001-ilo` to `srv001`: the host and its BMC are one Machine, so a host
reachable from the users' Zone leads into the out-of-band Zone. No special case: to keep them apart, don't
declare the suffix.

**A false positive.** `web` (DMZ) and `web-adm` (an unrelated admin portal) share the stem once `-adm` is
declared. `different-machines;web;web-adm` keeps them apart, while `web-bck` still joins `web`.

**A legacy name.** `old-box-17` is in fact `srv001`: `same-machine;srv001;old-box-17`. Add
`same-machine;old-box-17;legacy-17` and all three are one Machine.

**A contradiction.** `same-machine;web;web-adm` and `different-machines;web;web-adm` together: the file does not
load, the error names both lines. Remove one.

## In the app

**Machine names** (after Inventory & Zones): suffix and prefix chips (type, ++enter++; ✕ removes), the rules
written by hand joins and separations, and a live preview: how many Machines are joined, which span several
Zones (Pivot candidates), and why each name is in. Edits make a draft, highlighted in amber until **Save**;
leaving with unsaved changes asks first. The file itself, on disk and as a diff, is at the bottom.

**Inventory**: the read-only **Machine** column shows the joined Machine (click it to show only that Machine),
**Joined Machines only** filters the grid. Right-click any cell of a row, then choose in its menu:

| Gesture | What it writes |
|---|---|
| **Join to a Machine…** (type, arrows, ++enter++) | Removes a `different-machines` line between the two, else adds `same-machine;<Machine>;<name>` |
| **Separate from <Machine>** | Removes the name's `same-machine` lines, else (an affix joined it) adds `different-machines;<stem>;<name>` |

The two are inverses, save at once, never write a file that fails to load, and ++ctrl+z++ undoes them. The
toast names the line written or removed, and the other names a chain split separates. Nothing stops you from
editing the file with `vi`, `sed` or `grep`: the app reads it again on reload.
