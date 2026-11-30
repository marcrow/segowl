# The Mission folder

Everything for one engagement lives in one folder: the only state of SegOWL, easy to archive with the
engagement, to copy, to compare (see [ADR 0003](../adr/0003-mission-folder-is-the-only-state.md)).

```
mission/
  inventory.csv            ip;zone;type;name;tags
  port_groups.csv          optional, overrides the default Port Groups
  flow_policy.csv          optional, the expected flows
  automations.ini          optional, condition → action rules
  scan_targeting.csv       optional, per-profile Zone/Tag targeting
  machine_names.csv        optional, which inventory names are one Machine
  scans/<source_ip>/*.xml  any file name, one folder per Source
  report/                  generated
```

## The inventory

One line per **Interface**, `;` separated, optional header. In the app: **Inventory & Zones**, paste the client's
spreadsheet or edit the grid.

```
ip;zone;type;name
10.0.2.1;internal;vm;app-01
```

| Column | Meaning |
|---|---|
| `ip` | One Interface. A duplicate IP is an error. |
| `zone` | The segmentation **intent**: T0, users, DMZ, OOB… Not an observed VLAN or subnet. |
| `type` | Optional, snake_case: `vm`, `ilo`, `switch`… |
| `name` | Optional: the **Machine**. Interfaces sharing a name are one Machine. Without a name, the Machine is the IP. |

### Machines on several Zones

One row per Interface, the same name:

```
10.0.2.1;T1-service;vm;app-01
10.9.0.1;T0-admin;vm;app-01
10.8.0.1;ilo;ilo;app-01
```

A Machine spanning several Zones that a Source reaches is a **Pivot Machine**: a one-hop path from the
Source's Zone to its other Zones. The report lists them.

Names that differ per network (`srv001`, `srv001-adm`, from reverse DNS) can stay as they are:
[Machine names](machine-names.md) joins them into one Machine without rewriting the inventory.

### Machine Tags

The `tags` column labels a Machine for grouping: `windows`, `admin`, `vmware`… Tags are per Machine (every
Interface shares them), comma-separated, lowercase `[a-z0-9_-]`. They feed
[scan targeting](scanning.md#scan-targeting) and [Automation conditions](automations.md).

Tags can be **manual** (the auditor typed them in the inventory) or **derived** (computed by a tag
Automation from Scan results). Derived tags are read-only: they appear in the report and in the editor but are
never written to `inventory.csv`.

**Filter by tags.** In **Inventory & Zones**, type `#windows #admin` in the **Machine Tags** field: only the
Interfaces of the Machines carrying **every** tag picked stay shown (AND), manual and derived tags alike. While
you type, the list gives how many Machines each tag would leave under the other filters (Zone, search); a tag
leaving none is greyed. The count reads "2 of 34 Interfaces shown", a notice says what is shown, the matching
tags are outlined, and **Show all** brings everything back. Editing still works on what is shown: tag a subset,
fix its names. The report has the same field ([Reading the report](report.md#the-tabs)).

### Renaming a Zone

Click a Zone in the **Zones** list: its bar appears above the grid. **✎ Rename**, type the new name, ++enter++
(++esc++ cancels; double-clicking the Zone in the list works too): the Zone is renamed in one gesture
everywhere it is named: `inventory.csv`, `zones.csv`, the Flow Policy, the Automation conditions and the
Saved Queries (`zone = T1` and `from = T1` become `zone = tier1`, `from = tier1`; a Machine or a tag named `T1`
is left alone) and the Scan Profile targeting. All the files are rewritten, or none. The report is identical
but for the name.

A name already taken by another Zone is refused: merging two Zones is not a rename. Undo (++ctrl+z++) stops at
a rename, since several files changed: rename back to undo it.

### Your own columns

Owner, criticality, OS, notes…: extra columns are allowed and shown in the report, with no logic attached. A
header line is then required to name them: `ip;zone;type;name;tags;owner;criticality`.

## Names from the Scans

Without `-n`, nmap resolves the name of each target. Once the Scans are in, **Inventory › Names from Scans**
proposes them for the empty names (short name or FQDN, `⇄ DNS` badge), shows conflicts between Sources and
offers the IPs missing from the inventory.

!!! tip "Before the Flow Policy"
    Take the names first: Interfaces sharing a name become one Machine, the Pivot Machines appear, and the
    Flow Policy is written against the real Machines. Only empty names are filled, never yours. The Flow
    Policy page reminds you if names are waiting.

!!! note
    A name only proposes: one device may carry one name per network. Merging or splitting Machines stays
    your call, by renaming an Interface.
