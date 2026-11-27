# "Include UDP" toggle on Scan Profiles

Status: ready-for-agent
Blocked by: –
Spec: ../spec.md
Type: task

## What

- A Scan Profile states whether it includes UDP (stored in `scan_profiles.csv`; existing rows without the value mean "yes").
- Off: every `udp:*` port is dropped, whether it comes from a Port Group or is explicit, and `-sU` is removed from the options.
- Profile editor: the toggle is prominent, next to the ports; a badge "UDP via @admin" (naming the group) shows when UDP enters only through a group; the existing "expect hours" UDP warning stays.
- Shipped kit (`segowl/kits/segmentation/scan_profiles.csv`): `connect` is TCP-only; `broad` keeps UDP.

## Acceptance

- `connect` exported command has no `-sU` and no `U:` port spec; runs as a non-root user.
- A profile with toggle off and explicit `udp:53` exports no UDP.
- Profiles without the new value behave exactly as before.
- Docs: `docs/guide/scanning.md` explains the toggle and the root requirement of UDP.
