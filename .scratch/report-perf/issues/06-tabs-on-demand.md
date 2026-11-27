# Build the report tabs progressively: the first at once, the others in the background

Status: done
Blocked by: 03
Spec: ../spec.md
Type: task

## Why

After 02 + 03, a 3 000-Interface Mission still loads in ~3.8 s (was 10 s): 550 k DOM elements outside the panes
(All targets 160 k, Scans · Conflicts 102 k, Flow Policy 97 k, host → host matrix 82 k, Coverage 65 k).

## What

- Decided with the user: every tab but the first is carried as inert text (03's mechanism), built after the first
  one is shown, one after the other in the background; a click on a tab not built yet builds it at once.
- A tab built late gets what the page gives on load: table search and sort, Scan links, Port Group filter,
  the Diff result, the diagrams when shown.

## Acceptance

- On a ~3 000-Interface Mission the first tab is shown in under 2 s in Chrome.
- Every tab shows what it showed before, whether opened before or after its background build.
- Still one offline file.

## Comments

- Done. Only the Global tab is built at load (86 k DOM elements, was 2.1 M); the others in the background, a click builds one at once.
