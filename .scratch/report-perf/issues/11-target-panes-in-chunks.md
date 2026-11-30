# Compress the Per target panes in chunks

Status: needs-triage
Blocked by: –
Spec: ../spec.md
Type: task

## What

On mission3k the 2 879 Per target panes are compressed one by one: 7.45 MB of the 18.6 MB report. Compressed
together they weigh ~2 MB (gzip finds the repetition across panes). Chunks of, say, 50 Machines would keep most of
the gain while opening a Machine still unpacks little.

## Acceptance

- mission3k report ~5 MB lighter; opening a Machine stays instant.
