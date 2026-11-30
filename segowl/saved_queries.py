"""Saved Queries (GLOSSARY): named conditions, in the Automation language, drawn live as a diagram.

Stored in saved_queries.ini (stdlib configparser), one section per query: `condition = …`. The shipped
kit's base queries (kits/segmentation/saved_queries.ini) show as "From the Auditor Kit"; a Mission query of
the same name replaces one. Read-only on the observations: running a query changes no file.
"""

from __future__ import annotations

import configparser
import os
from dataclasses import dataclass
from pathlib import Path

from segowl.automations import ParseError, is_portable, parse_condition
from segowl.port_groups import HIGHLIGHT, PortGroups
from segowl.ports import format_ranges, in_port_set, port_label

FILE = "saved_queries.ini"
SHIPPED = Path(__file__).resolve().parent / "kits" / "segmentation" / FILE  # the shipped kit's base queries
MAX_ROWS = 20_000  # ponytail: matches sent to the page; a -Pn query without state can exceed it, page says so


@dataclass
class SavedQuery:
    name: str
    condition: str


def load(path: str | Path, groups: PortGroups | None = None) -> list[SavedQuery]:
    """The queries of a saved_queries.ini ([] when absent); a condition that does not parse is an error naming
    its query."""
    if not os.path.isfile(path):
        return []
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(path, encoding="utf-8")
    out = []
    for name in cp.sections():
        cond = cp[name].get("condition", "").strip()
        try:
            parse_condition(cond, groups)
        except ParseError as e:
            raise ValueError(f"[!] {Path(path).name} [{name}]: {e}") from None
        out.append(SavedQuery(name, cond))
    return out


def save(path: str | Path, queries: list[SavedQuery]) -> None:
    cp = configparser.ConfigParser(interpolation=None)
    for q in queries:
        cp[q.name] = {"condition": q.condition}
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        cp.write(fh)
    os.replace(tmp, path)


def portable(condition: str) -> bool:
    return is_portable(parse_condition(condition)[1])


def run(inv, observations: list[dict], condition: str, groups: PortGroups, derived: dict) -> dict:
    """The matches of `condition` and what the page draws them with: every Interface they involve (the matched
    Machines' other Interfaces included), each with its Machine, Zone and tags. Raises ParseError."""
    pred, fields = parse_condition(condition, groups)
    pred.bind(observations)
    hits = [o for o in observations if pred(o)]
    machines = {o["machine"] for o in hits}
    ips = {o["target"] for o in hits} | {o["source"] for o in hits}
    ips |= {ip for ip, h in inv.items() if h.machine in machines}
    size: dict[str, int] = {}
    for h in inv.values():
        size[h.machine] = size.get(h.machine, 0) + 1
    admin = groups.get(HIGHLIGHT, {})

    def host(ip: str) -> dict:
        h = inv[ip]
        manual = [t.strip() for t in h.extra.get("tags", "").split(",") if t.strip()]
        return {
            "ip": ip,
            "name": h.name,
            "zone": h.zone,
            "type": h.htype,
            "machine": h.machine,
            "multi": size[h.machine] > 1,
            "tags": manual + sorted(derived.get(h.machine, set()) - set(manual)),
        } | ({"why": h.why} if h.why else {})

    def row(o: dict) -> list:
        p = (o["port"], o["protocol"])
        if o.get("_grouped"):  # a range, TCP implied as in port_label
            r = format_ranges(o["ranges"])
            label = r if o["protocol"] == "tcp" else f"{o['protocol']}:{r}"
        else:
            label = port_label(p)
        return [
            o["source"],
            o["target"],
            label,
            o["state"],
            o["policy"],
            not o.get("_grouped") and in_port_set(p, admin),
        ]

    return {
        "rows": [row(o) for o in hits[:MAX_ROWS]],
        "total": len(hits),
        "hosts": {ip: host(ip) for ip in sorted(ips)},
        "portable": is_portable(fields),
    }
