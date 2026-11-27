# Base Saved Queries in the shipped Auditor Kit

Status: ready-for-agent
Blocked by: 03
Spec: ../spec.md
Type: task

## What

- `saved_queries.ini` joins the kit files (`segowl/kits.py` FILES): "Save as a kit" keeps the portable queries only,
  applying a kit merges them as it does Automations.
- Shipped base queries (portable): admin ports open across Zones (`port = @admin and state = open and cross = true`),
  Undeclared Flows (`state = open and policy = undeclared`), open but denied (`state = open and policy = deny`),
  Pivot Machines (`pivot = true`), SMB and RDP on one Machine (`has(…) and has(…) and state = open`).

## Acceptance

- A new Mission shows the base queries under "From the Auditor Kit"; each runs without error on the lab Mission.
