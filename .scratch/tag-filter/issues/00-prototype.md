# Prototype: the Machine Tag filter in the inventory and the report

Status: resolved
Blocked by: –
Spec: ../spec.md
Type: prototype

## Question

Which gesture picks the tags (same in the app Inventory and in the report), and what does each report view do once
narrowed? Variants: A chips bar (as the Port Group bar), B "Machine Tags ▾" picker with search and checkboxes (as Scan
Profile targeting), C `#tag` tokens in a search field with autocomplete.

Also to settle: tags narrow the flow targets only, or either end of a flow; AND only (Scan Profile targeting also
offers OR).

## Answer

Prototype: branch `prototype/tag-filter` (commit 894a953), `.scratch/tag-filter/prototype.html`, open it from file://
(`?variant=A|B|C`, `?screen=inv|report`, `&many=1`).

Verdict (user, 2026-11-27): **variant C**, `#tag` tokens with autocomplete, in the Inventory and the report.
**AND only**: in this context OR is less coherent (Scan Profile targeting keeps its OR, it selects what to scan).

Not answered, default kept from the prototype: tags narrow the **flow targets** (a Source's own tags do not keep its
flows); revisit if the user asks.

Report behaviour validated as shown: tab counts "n of m", rows dropped (Per target, Pivot Machines, Findings), Per
source keeps its tagged targets, Zone matrix and global diagram recounted ("2 of 9"), Scans and Diff "not narrowed",
combines with the Port Group filter, not remembered when the report is reopened.

Rejected: A (chips bar: does not scale past ~20 tags), B (picker with checkboxes).

Raised at the same time, traced separately: copy one or more columns of any table as text (`.scratch/copy-columns`).
