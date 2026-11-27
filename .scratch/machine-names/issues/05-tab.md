# "Machine names" tab in the app

Status: done
Blocked by: 02
Spec: ../spec.md
Type: task

## What

Follows the validated prototype, variant A (branch `prototype/machine-names`) and the spec's UI section.

- New tab after "Inventory & Zones": suffix and prefix chips (Enter adds, ✕ removes, count of names each strips); the "Joined by hand" and "Kept apart" rules listed with ✕, **no input fields** for them, a hint pointing to the gestures; help panel with the spec's examples and a link to the guide.
- Live preview of the draft: "N Machines joined (on disk: M)", Zones per joined Machine with a "Pivot candidate" badge, why each name is joined, one-click "Separate" (removes the `same-machine` line, or writes `different-machines` for an affix join).
- Unsaved changes in amber (preview cards and rows, affix chips and rules), "Show only the unsaved changes" switch.
- Errors (contradictions, unknown kinds) shown inline with the offending lines; Save blocked until the draft loads.
- Leaving the tab unsaved: modal Stay / Leave without saving / Save and leave (`.mback`, no native popup); `beforeunload` for the browser tab.
- The file (on disk, draft diff) shown in this tab only.
- App CSS/JS components (`app.css`, `app_common.js`); undo via `undoable()`.

## Acceptance

- Saving writes `machine_names.csv`; hand edits made in a terminal show up on reload.
- Docs: Overview (`segowl/assets/overview.html`) mentions the tab.

## Comments

Done: `/machine-names` (`machine_names.html`, `app_machine_names.js`, CSS in `app.css`). For 06:
- The resolver stays in Python: `GET /api/machine-names` → `{text, fp, preview}`; `POST /api/machine-names/preview {text, op}` edits a draft;
  `POST /api/machine-names {fp, op}` applies a gesture to the file on disk and saves it (`{text, fp}` saves a draft).
  `op`: `{add: line}`, `{remove: n}`, `{join: [name, target]}`, `{separate: name}`; the reply carries `log` (lines −/+) and `also`
  (names a chain split separates).
- `preview.machine_of` (ip → Machine), `preview.all` (every Machine name, stems included), `preview.machines` (joined, with
  members and why) feed the Inventory column and the Join search.
- `machine_names.join` / `separate` are pure and refuse (ValueError) a file that would not load.
