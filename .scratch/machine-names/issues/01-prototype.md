# Prototype the Machine names tab and the inventory gestures

Status: resolved
Blocked by: –
Spec: ../spec.md
Type: prototype

## Question

Does the flow feel right before we code it: declaring affixes with a live preview of joins, separating a wrong join in one click, joining two names from the inventory by right-click + name search, reading the "Machine" column?

## Deliverable

Throwaway HTML prototype on realistic names (srv001, srv001-adm, srv001-bck, web, web-adm, old-box-17, a `-ilo`), validated by the user before tickets 05 and 06.

## Answer

Prototype: branch `prototype/machine-names` (commit 6e048ba), `.scratch/machine-names/prototype.html`, open it from file://.

Verdict (user, 2026-11-27): **variant A** (dedicated tab, form + live preview), with these changes, all folded into the spec's UI section:
- no input fields for same/different pairs (unusable): joining is done by right-click in Inventory, separating by "Separate" in the preview or in Inventory; the tab keeps the list of those rules, removable with ✕;
- `machine_names.csv` shown in the Machine names tab only, not in Inventory;
- unsaved changes highlighted (amber) with a "show only the unsaved changes" switch;
- leaving the tab unsaved asks for confirmation (modal, not a native popup).

Rules settled (ticket 02): `different-machines` cuts only that pair's affix join (`web-bck` still joins `web`); a lone affixed name is renamed after its stem (`srv003-adm` → `srv003`).

Rejected: B (panel in Inventory, grid as preview), C (raw file editor).
