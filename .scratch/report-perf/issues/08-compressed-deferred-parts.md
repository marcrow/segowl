# Compress the deferred tabs and panes

Status: done
Blocked by: 06, 07
Spec: ../spec.md
Type: task

## What

- After 06, loading is bound by the file's bytes (~23 ms / MB in Chrome), mostly the deferred panes (64 MB of
  HTML). Decided with the user: every deferred part (03, 06) is stored gzip + base64 and inflated in the browser
  when opened (native `DecompressionStream`, no dependency, still one offline file). Opening becomes async (ms).

## Acceptance

- On a ~3 000-Interface Mission `report.html` is ~35 MB (was 121 MB) and the first tab shows in under 2 s.
- Every tab, pane and detail row shows what it showed before.

## Comments

- Done. mission3k: 18.6 MB (was 122.8 MB before 02). Needs a browser with DecompressionStream (Chrome / Edge 80+, Firefox 113+, Safari 16.4+), written in docs/guide/report.md; see 10 for older ones. First tab ~2 s, accepted by the user.
