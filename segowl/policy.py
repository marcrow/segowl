"""Flow Policy: the optional, auditor-supplied statement of allowed / denied flows (ADR-0002).

flow_policy.csv: src;dst;ports;action;comment
  src, dst : a Zone, a Machine or *
  ports    : *, 22,443, 8000-8100, udp:161, @<Port Group>, combinable (22,@web)
  action   : allow | deny (empty = no decision yet, the row is skipped)

The most specific rule wins: src (Machine > Zone > *), then dst, then ports (listed > *);
at equal specificity deny wins. A flow no rule covers is Undeclared, never a Finding.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field

from segowl import csvfile
from segowl.inventory import Host, Inventory
from segowl.port_groups import PortGroups
from segowl.ports import Port, PortSet, in_port_set, parse_port_set

ALLOW, DENY, UNDECLARED = "allow", "deny", "undeclared"
SEVERITY = {DENY: 2, UNDECLARED: 1, ALLOW: 0}  # to colour an edge carrying several flows
ANY, ZONE, MACHINE = 0, 1, 2  # specificity of a src / dst


@dataclass
class Rule:
    line: int
    src: str
    dst: str
    ports_spec: str
    action: str
    comment: str
    src_kind: int
    dst_kind: int
    ports: PortSet | None  # None = any port
    machines: dict[str, str] = field(default_factory=dict)  # real name joined into a Machine -> Machine

    @property
    def specificity(self) -> tuple[int, int, int]:
        return self.src_kind, self.dst_kind, 0 if self.ports is None else 1

    def _side(self, name: str, kind: int, h: Host) -> bool:
        # a Machine named by any of its real names (machine_names.csv) is the whole Machine
        machine = self.machines.get(name, name)
        return kind == ANY or (kind == ZONE and h.zone == name) or (kind == MACHINE and h.machine == machine)

    def matches(self, src: Host, dst: Host, port: Port) -> bool:
        return (
            self._side(self.src, self.src_kind, src)
            and self._side(self.dst, self.dst_kind, dst)
            and (self.ports is None or in_port_set(port, self.ports))
        )

    def __str__(self) -> str:
        return f"#{self.line} {self.src} -> {self.dst} {self.ports_spec} {self.action}"


def _kind(name: str, inv: Inventory, where: str) -> int:
    if name == "*":
        return ANY
    is_zone = any(h.zone == name for h in inv.values())
    is_machine = any(name in (h.machine, h.name) for h in inv.values())
    if is_zone and is_machine:
        sys.exit(f"[!] {where}: {name!r} is both a Zone and a Machine of the inventory")
    if not (is_zone or is_machine):
        sys.exit(f"[!] {where}: {name!r} is neither a Zone nor a Machine of the inventory")
    return MACHINE if is_machine else ZONE


def _ports(spec: str, groups: PortGroups, where: str) -> PortSet | None:
    if spec in ("", "*"):
        return None
    try:
        return parse_port_set(spec, groups)
    except ValueError as e:
        sys.exit(f"[!] {where}: {e}")


def load_policy(path: str, inv: Inventory, groups: PortGroups, text: str | None = None) -> list[Rule]:
    """The Flow Policy at `path`, or in `text` (then `path` only names it in the messages)."""
    rules, skipped = [], 0
    for line_no, row in csvfile.rows(csvfile.read(path) if text is None else text):
        if row[0].lower() == "src":
            continue
        where = f"{path}:{line_no}"
        src, dst, ports, action, comment = (row + [""] * 5)[:5]
        if not action:
            skipped += 1
            continue
        if action.lower() not in (ALLOW, DENY):
            sys.exit(f"[!] {where}: action must be allow or deny, not {action!r}")
        rules.append(
            Rule(
                line_no,
                src,
                dst,
                ports or "*",
                action.lower(),
                comment,
                _kind(src, inv, where),
                _kind(dst, inv, where),
                _ports(ports, groups, where),
                {h.name: h.joined for h in inv.values() if h.joined and h.name in (src, dst)},
            )  # fmt: skip
        )
    if skipped:
        print(f"[!] {path}: {skipped} row(s) without action skipped (no decision yet)", file=sys.stderr)
    return rules


def decide(rules: list[Rule], src: Host, dst: Host, port: Port) -> Rule | None:
    """The rule that decides this flow, None when it is Undeclared."""
    hits = [r for r in rules if r.matches(src, dst, port)]
    if not hits:
        return None
    best = max(r.specificity for r in hits)
    top = [r for r in hits if r.specificity == best]
    return next((r for r in top if r.action == DENY), top[0])


def worst(statuses: list[str]) -> str | None:
    return max(statuses, key=SEVERITY.__getitem__, default=None)
