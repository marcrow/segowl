# Build the Global host → host matrix after the first paint

Status: needs-triage
Blocked by: –
Spec: ../spec.md
Type: task

## What

After 08 the load is bound by the Global tab, built at once: 5.25 MB, of which the host → host matrix is 82 k of its
86 k DOM elements (mission3k). It sits below the diagram and the zone matrix: it could come as a deferred part
(06's mechanism), built right after the first paint, so the top of the Global view shows well under 1 s.

## Acceptance

- The Global view shows its diagram and zone matrix in under 1 s on mission3k; the host matrix follows by itself.
