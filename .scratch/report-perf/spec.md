# Report performance: regenerate and open the report in under a second or two

Status: ready-for-agent

Vocabulary: `GLOSSARY.md` (Mission, Scan, Source, Interface, Machine). Measurements: synthetic Missions, notes kept in the session scratchpad (`perf/REPORT.md`); summary below.

## Problem

Field Mission: ~10 Scans, a few thousand Machines, 5–10 s on every click on "Report".

- **Every click, no edit** (the reported symptom): the browser re-parses a 60–120 MB `report.html` (1.4–2 M DOM elements): 5.9 s at 62 MB, 14.5 s at 123 MB. The server answers in 0.00 s. Half the weight is the Per target tab, whose ~2 700 Machine panes are all in the DOM, hidden. 10.5 MB is the same `zones` + `machines` palette repeated in every graph blob (`render/html.py:838`, `847`, `869`).
- **First click after an edit**: regeneration, 145 s at 3 000 Interfaces, dominated by two quadratic loops:
  - `_port_detail` (`render/html.py:234`) calls `a.scan_row(sc)` (`analysis.py:250`) for every table row; memoising it gives a byte-identical report, 145 → 27 s.
  - `Analysis.sources` (`analysis.py:242`) is a property re-sorting the inventory through `ordered_ips` (`inventory.py:75`) ~15 k times; palettes (`render/common.py:42-53`) recomputed per graph. Caching both: 27 → 5.5 s.

## Goal

Report clicks feel instant at a few thousand Machines; regeneration after an edit stays in seconds.

Non-goals: async regeneration, ETag/304 (saves the transfer, not the parsing).

## Constraints

- The report stays one self-contained offline file (no CDN).
- Tickets 01 and 02 change no output content: the report must stay byte-identical (01) or render identically (02).

## Tickets

01 loops, 02 palette once, 03 panes on demand, 04 parsed-Scan cache (needs-triage, minor), 05 panes from data (needs-triage, idea), 06 tabs built progressively, 07 Diff Coverage once, 08 compressed deferred parts. Ideas (needs-triage): 09 host matrix after first paint, 10 old-browser message, 11 Per target panes in chunks, 12 Diff on first show, 13 big Source diagram.
