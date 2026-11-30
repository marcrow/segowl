# Tag filter in the report

Status: done
Blocked by: 01
Spec: ../spec.md
Type: task

## What

- The same `#tag` token field in the report's top bar (shared code with the Inventory where possible; offline).
- Narrows the flow targets; tab counts "n of m"; rows dropped in Per target, Pivot Machines, Findings; Per source
  keeps tagged targets; Zone matrix and global diagram recounted; Scans and Diff marked "not narrowed"; combines with
  the Port Group filter; not remembered on reopen.
- Same multi-tag AND filter in the report, applied to tables and diagrams; Machine Tags (manual + derived) embedded in the report data.

## Acceptance

- Works offline; the filter state shows clearly so a reader knows the view is narrowed.
- Docs: `docs/guide/report.md`.

## Comments

- Done: the same `tag_filter.js` inlined in the report; `#tag-data` (html.py `_tag_filter`) carries every Machine's
  tags and what is recounted (targets reached per Zone pair and per Source, Pivot Machines, Findings, undeclared
  flows), so the "n of m" counts never wait for a deferred tab. Rows and panes carry `data-m` (the target Machine) and
  hide with `.tagoff`; the host matrix hides the target columns too. Test: Chrome seam in `tests/test_outputs.py`.
