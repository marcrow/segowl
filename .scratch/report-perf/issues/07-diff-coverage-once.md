# Carry each Coverage once in the Diff data

Status: done
Blocked by: –
Spec: ../spec.md
Type: task

## What

- `#diff-data` repeats the tested ports (`tested`) in every cell: 25.6 MB of its 31 MB on a 3 000-Interface
  Mission, for one distinct value. The distinct Coverages go once in the data, each cell points to its own.

## Acceptance

- The Diff shows the same rows as before.
- On a ~3 000-Interface Mission the Diff data shrinks by ~25 MB.

## Comments

- Done. 25.6 MB of repeated Coverage removed on mission3k; the Diff shows the same rows (Chrome test on the demo).
