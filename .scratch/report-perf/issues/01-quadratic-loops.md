# Remove the two quadratic loops of report generation

Status: done
Blocked by: –
Spec: ../spec.md
Type: task

## What

- `_source_table_html` builds `{sc.name: a.scan_row(sc)}` once per Source and passes it to `_port_detail` (or `scan_row` is cached on `Analysis`, keyed by Scan name).
- `Analysis.sources` becomes a `cached_property`; `machine_palette` / `zone_palette` and `ordered_ips` computed once per `Analysis`.
- Optional: `Scan.name` (`nmap.py:66`) as `cached_property` (1.4 M calls).

## Acceptance

- Test: `report.html` generated before and after on a Mission with several Scans per Source (conflicts, Diff) is byte-identical.
- A synthetic Mission of ~3 000 Interfaces regenerates in under 10 s (was 145 s).

## Comments

**2026-11-27 — done.** `Analysis.scan_row` memoised per Scan (fixes `_port_detail` and the Diff tab), `sources` / `ordered_ips` / `zone_palette` / `machine_palette` are `cached_property` on `Analysis`, `html.py` uses them. `Scan.name` caching tried: no measurable gain, dropped.

- `report.html` byte-identical before/after: test fixture (4 Scans on one Source, conflicts + Diff), demo, synthetic 600 and 3 000-Interface Missions.
- `write_html`, 3 000 Interfaces: 1 371 s → 7.7 s. 600 Interfaces: 65.5 s → 1.5 s.
- Full regeneration (`segowl <mission>`) at 3 000 Interfaces: 18.3 s, not < 10 s. The rest is linear: Scan parsing (ticket 04), `build_matrix` / `analyze`, Automations. No quadratic loop left.
