# Say so when the browser cannot unpack a tab

Status: needs-triage
Blocked by: –
Spec: ../spec.md
Type: task

## What

Since 08 every tab but Global, every pane and port-detail row is gzip-compressed and unpacked with
`DecompressionStream` (Chrome / Edge 80+, Firefox 113+, Safari 16.4+). On an older browser (an offline client
machine) they stay blank, with only an unhandled promise rejection in the console. `build()` in report.js could
catch it and write in place: "This browser cannot open this part of the report (needs Chrome 80+, Firefox 113+,
Safari 16.4+)".

## Acceptance

- Without `DecompressionStream`, opening a tab shows the message instead of a blank tab.
