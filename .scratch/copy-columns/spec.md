# Copy columns of any table as text

Status: needs-triage

Vocabulary: `GLOSSARY.md` (Interface, Machine, Machine Tag, Saved Query).

Raised by the user on 2026-11-27 while validating the tag filter prototype.

## Goal

From any table of the app and of the report, after any filter (Zone, search, Machine Tags, Port Group, Saved Query
matches), copy one or more columns as plain text, to bridge to other tools: IP lists for nmap, netexec and the like,
wordlists of Machine names.

## Constraints and open questions

- Every table, every filter: what is copied is what is shown (filtered rows, in the shown order).
- One column: one value per line. Several columns: to decide (tab-separated, `;` as the Mission files, or `ip:port`
  style joins).
- Deduplicate (an IP list must not repeat the IP of every port row)? Likely an option, or always for one column.
- Gesture to decide (prototype): column header menu, selecting columns then Ctrl+C, a "Copy…" button with a column
  picker.
- The report stays offline (clipboard API from a `file://` page, fallback when it is refused).

## Tickets

To cut after triage (probably a prototype first: UI feature).
