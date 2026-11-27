# Admin Port Group coverage and a visible "Include UDP" toggle on Scan Profiles

Status: ready-for-agent

Vocabulary: `GLOSSARY.md` (Port Group, Port Label, Scan Profile, Auditor Kit).

## Problem

- Field Mission: WinRM's 47001 listener was missing from `admin`. A review (session scratchpad `admin-group-review.md`) found more management ports missing.
- `admin` contains `udp:161,udp:623`, so every profile using `@admin` silently adds `-sU` (`scan_profiles.py:110`). The shipped `connect` profile (`-sT`, meant for non-root use) then fails: nmap refuses `-sU` without root. A "full TCP" or pivot sweep becomes UDP-dependent.
- `admin` has three roles: bold highlight in every view, `@admin` in the Flow Policy, scan list. Removing its UDP ports would lose the highlight on reachable SNMP/IPMI, hence a per-profile toggle rather than a second `admin-tcp` list (decided with the user).

## Goal

The admin group covers the common management planes, and a Scan Profile says, visibly, whether it includes UDP.

## Constraints

- One `admin` group; no duplicated TCP list.
- Existing profiles keep UDP (no silent change mid-Mission), except the shipped `connect`, which becomes TCP-only.
- The toggle and its effect are visible in the profile editor, and a badge says where UDP comes from ("UDP via @admin").
- Docs: `docs/guide/scanning.md` (toggle, why `connect` is TCP-only), `docs/guide/auditor-kit.md` if the kit file format changes.

## Tickets

01 admin group additions, 02 UDP toggle.
