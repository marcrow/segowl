# Rename a Zone from the inventory

Status: ready-for-agent

Vocabulary: `GLOSSARY.md` (Zone, Flow Policy, Automation).

## Goal

Rename a Zone in one gesture, every reference following.

## Constraints

- Atomic: `zones.csv`, `inventory.csv`, `flow_policy.csv` and Zone references in `automations.ini` conditions are rewritten together, or nothing is.
- Refused when the new name already exists (merging two Zones is a separate, future action).
- Scan Profile targeting by Zone is chosen per export and not stored: nothing to rewrite there.
- Docs: inventory section of the guide.

## Tickets

01 rename.
