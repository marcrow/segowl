"""Automations: condition → action engine for post-scan processing (GLOSSARY).

Stored in automations.ini (stdlib configparser), one section per Automation.
Two action types: tag (derive a Machine Tag) and exclude (remove observations).
"""

from __future__ import annotations

import configparser
import html
import os
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from segowl.inventory import Inventory
from segowl.nmap import HostRecord, Scan
from segowl.port_groups import PortGroups, load_port_groups
from segowl.ports import in_port_set, overlaps

if TYPE_CHECKING:
    from pathlib import Path

    from segowl.policy import Rule

TAG_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
# zone: the Interface's Zone; source / from: the Source (name or IP) and its Zone; policy: the Flow Policy
# verdict of an OPEN observation; cross: Interface and Source in different Zones; pivot: OPEN on a Pivot
# Machine
FIELDS = {"port", "state", "protocol", "zone", "machine", "tag", "source", "from", "policy", "cross", "pivot"}
STATES = {"open", "closed", "filtered", "unfiltered"}
PROTOCOLS = {"tcp", "udp"}
POLICIES = {"allow", "deny", "undeclared"}
BOOLEANS = {"true", "false"}
PORTABLE_FIELDS = {
    "port",
    "state",
    "protocol",
    "tag",
    "policy",
    "cross",
    "pivot",
}  # no Zone, Machine or Source
MAX_LEN = 500
MAX_DEPTH = 4


# ---------------------------------------------------------------- condition parser


class ParseError(Exception):
    pass


def _spans(text: str) -> list[tuple[str, int, int]]:
    """Tokens of a condition with where each starts and ends in `text`: words, operators, parentheses,
    quoted strings (the token is the text between the quotes, the span includes them)."""
    tokens: list[tuple[str, int, int]] = []
    i, n = 0, len(text)
    while i < n:
        if text[i].isspace():
            i += 1
        elif text[i] == '"':
            j = text.index('"', i + 1) if '"' in text[i + 1 :] else n
            tokens.append((text[i + 1 : j], i, min(j + 1, n)))
            i = j + 1
        elif text[i] in "()":
            tokens.append((text[i], i, i + 1))
            i += 1
        elif text[i : i + 2] == "!=":
            tokens.append(("!=", i, i + 2))
            i += 2
        elif text[i] == "=":
            tokens.append(("=", i, i + 1))
            i += 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in '"()=' and text[j : j + 2] != "!=":
                j += 1
            tokens.append((text[i:j], i, j))
            i = j
    return tokens


def _tokenize(text: str) -> list[str]:
    return [t for t, _, _ in _spans(text)]


ZONE_FIELDS = ("zone", "from")  # the fields whose value is a Zone: a Zone rename rewrites them
MACHINE_FIELDS = ("machine", "source")  # likewise for a Machine rename


def rename_in_condition(text: str, fields: tuple[str, ...], old: str, new: str) -> tuple[str, int]:
    """`text` with the value `old` of every comparison on one of `fields` replaced by `new` (quoted when it
    needs to be); everything else, spacing included, is kept. Returns (text, replacements)."""
    sp, out, n = _spans(text), text, 0
    for k in range(len(sp) - 2, 0, -1):  # from the end: earlier spans keep their offsets
        (f, _, _), (op, _, _), (v, i, j) = sp[k - 1], sp[k], sp[k + 1]
        if f.lower() in fields and op in ("=", "!=") and v == old:
            q = new if new and not any(c in new for c in ' \t"()=!') else f'"{new}"'
            out, n = out[:i] + q + out[j:], n + 1
    return out, n


def rename_in_ini(text: str, fields: tuple[str, ...], old: str, new: str) -> tuple[str, int]:
    """automations.ini (or any file of `condition = …` lines) with its conditions renamed; the rest kept."""
    out, n = [], 0
    for line in text.splitlines(keepends=True):
        key, sep, value = line.partition("=")
        if sep and key.strip().lower() == "condition":
            value, k = rename_in_condition(value, fields, old, new)
            line, n = key + sep + value, n + k
        out.append(line)
    return "".join(out), n


class _HasNode:
    """Machine-level predicate: true for all observations of a machine if any matches inner."""

    __slots__ = ("inner", "_machines")

    def __init__(self, inner):
        self.inner = inner
        self._machines: set[str] = set()

    def bind(self, observations: list[dict]):
        self._machines = {obs["machine"] for obs in observations if self.inner(obs)}

    def __call__(self, obs):
        return obs["machine"] in self._machines


@dataclass
class _Parser:
    tokens: list[str]
    pos: int = 0
    depth: int = 0
    fields_used: set[str] = field(default_factory=set)
    has_nodes: list[_HasNode] = field(default_factory=list)
    groups: PortGroups | None = None  # None: @group is not checked (it then matches nothing)

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def eat(self, expected: str | None = None) -> str:
        t = self.peek()
        if t is None:
            raise ParseError("unexpected end of condition")
        if expected is not None and t != expected:
            raise ParseError(f"expected {expected!r}, got {t!r}")
        self.pos += 1
        return t

    def parse_or(self):
        left = self.parse_and()
        while self.peek() == "or":
            self.eat("or")
            right = self.parse_and()
            a, b = left, right

            def _or(obs, _a=a, _b=b):
                return _a(obs) or _b(obs)

            left = _or
        return left

    def parse_and(self):
        left = self.parse_atom()
        while self.peek() == "and":
            self.eat("and")
            right = self.parse_atom()
            a, b = left, right

            def _and(obs, _a=a, _b=b):
                return _a(obs) and _b(obs)

            left = _and
        return left

    def parse_atom(self):
        t = self.peek()
        if t and t.lower() == "not":
            self.eat()
            inner = self.parse_atom()
            return lambda obs, _i=inner: not _i(obs)
        if t == "(":
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise ParseError(f"nesting depth > {MAX_DEPTH}")
            self.eat("(")
            node = self.parse_or()
            self.eat(")")
            self.depth -= 1
            return node
        if t and t.lower() == "has":
            self.eat()
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise ParseError(f"nesting depth > {MAX_DEPTH}")
            self.eat("(")
            inner = self.parse_or()
            self.eat(")")
            self.depth -= 1
            node = _HasNode(inner)
            self.has_nodes.append(node)
            return node
        f = self.eat()
        if f.lower() not in FIELDS:
            raise ParseError(f"unknown field {f!r}")
        f = f.lower()
        self.fields_used.add(f)
        op = self.eat()
        if op not in ("=", "!="):
            raise ParseError(f"unknown operator {op!r}")
        val = self.eat()
        if f == "port" and val.startswith("@"):
            return _group_comparison(op, val, self.groups)
        return _comparison(f, op, val)


def _group_comparison(op: str, val: str, groups: PortGroups | None):
    """port = @group: the port is in the Port Group (udp: entries match protocol udp); a grouped observation
    (a range of ports in one state) matches when its range meets the group. port != @group: a listed port
    outside it; never a grouped observation, as port != 22."""
    if groups is not None and val[1:] not in groups:
        raise ParseError(f"unknown Port Group {val!r} (known: {', '.join('@' + g for g in groups)})")
    ps = (groups or {}).get(val[1:], {})

    def inside(obs) -> bool:
        if obs.get("_grouped"):
            return overlaps(obs["ranges"], ps.get(obs["protocol"], []))
        return in_port_set((obs["port"], obs["protocol"]), ps)

    if op == "=":
        return inside
    return lambda obs: not obs.get("_grouped") and not inside(obs)


def _comparison(f: str, op: str, val: str):
    if f == "port":
        try:
            pval = int(val)
        except ValueError:
            raise ParseError(f"port must be an integer, got {val!r}") from None
        if not 1 <= pval <= 65535:
            raise ParseError(f"port must be 1–65535, got {pval}")
        # grouped-port observations (port=0 sentinel) never match a port comparison
        if op == "=":
            return lambda obs, _v=pval: obs["port"] == _v
        return lambda obs, _v=pval: obs["port"] != 0 and obs["port"] != _v
    if f == "state":
        v = val.lower()
        if v not in STATES:
            raise ParseError(f"state must be one of {STATES}, got {val!r}")
        # "filtered" also matches "open|filtered" and "closed|filtered" (spec / verdict.py)
        if op == "=":
            if v == "filtered":
                return lambda obs: obs["state"] in ("filtered", "open|filtered", "closed|filtered")
            return lambda obs, _v=v: obs["state"] == _v
        if v == "filtered":
            return lambda obs: obs["state"] not in ("filtered", "open|filtered", "closed|filtered")
        return lambda obs, _v=v: obs["state"] != _v
    if f == "protocol":
        v = val.lower()
        if v not in PROTOCOLS:
            raise ParseError(f"protocol must be tcp or udp, got {val!r}")
        if op == "=":
            return lambda obs, _v=v: obs["protocol"] == _v
        return lambda obs, _v=v: obs["protocol"] != _v
    if f == "machine":  # the shown name or any real name joined into it (machine_names.csv)
        is_it = lambda obs, _v=val: obs["machine"] == _v or _v in obs.get("names", ())  # noqa: E731
        return is_it if op == "=" else lambda obs: not is_it(obs)
    if f == "source":  # the Source's IP, Machine or any of its real names
        is_it = lambda obs, _v=val: _v in obs["source_names"]  # noqa: E731
        return is_it if op == "=" else lambda obs: not is_it(obs)
    if f == "policy":
        v = val.lower()
        if v not in POLICIES:
            raise ParseError(f"policy must be one of {', '.join(sorted(POLICIES))}, got {val!r}")
        return (lambda obs: obs["policy"] == v) if op == "=" else (lambda obs: obs["policy"] != v)
    if f in ("cross", "pivot"):
        v = val.lower()
        if v not in BOOLEANS:
            raise ParseError(f"{f} must be true or false, got {val!r}")
        want = (v == "true") == (op == "=")
        return lambda obs, _f=f: obs[_f] == want
    # zone, from, tag: string comparison
    if op == "=":
        return lambda obs, _f=f, _v=val: _v in obs[_f] if _f == "tag" else obs[_f] == _v
    return lambda obs, _f=f, _v=val: _v not in obs[_f] if _f == "tag" else obs[_f] != _v


class _BoundPred:
    """Callable wrapper that exposes bind() for has() nodes."""

    __slots__ = ("_fn", "_has_nodes")

    def __init__(self, fn, has_nodes):
        self._fn = fn
        self._has_nodes = has_nodes

    def __call__(self, obs):
        return self._fn(obs)

    def bind(self, observations: list[dict]):
        for node in self._has_nodes:
            node.bind(observations)


def parse_condition(text: str, groups: PortGroups | None = None) -> tuple[callable, set[str]]:
    """Parse a condition string into (predicate, fields_used).

    The predicate takes an observation of extract_observations. `groups`: the Port Groups `@name` may name (an
    unknown one is an error); None leaves them unchecked (enough to know the fields used).
    Call pred.bind(observations) before evaluation when the condition uses has().
    """
    text = text.strip()
    if not text:
        raise ParseError("empty condition")
    if len(text) > MAX_LEN:
        raise ParseError(f"condition too long ({len(text)} > {MAX_LEN})")
    tokens = _tokenize(text)
    if not tokens:
        raise ParseError("empty condition")
    p = _Parser(tokens, groups=groups)
    pred = p.parse_or()
    if p.pos < len(p.tokens):
        raise ParseError(f"unexpected token {p.tokens[p.pos]!r}")
    return _BoundPred(pred, p.has_nodes), p.fields_used


def is_portable(fields_used: set[str]) -> bool:
    return fields_used <= PORTABLE_FIELDS


# ---------------------------------------------------------------- Automation data


@dataclass
class Automation:
    name: str
    action: str  # "tag" or "exclude"
    condition: str
    tag: str = ""  # only for action=tag

    @property
    def fields_used(self) -> set[str]:
        _, fields = parse_condition(self.condition)
        return fields

    def safe_name(self) -> str:
        return html.escape(self.name)

    def safe_condition(self) -> str:
        return html.escape(self.condition)


def groups_beside(path: str | Path) -> PortGroups:
    """The Port Groups a condition file may name: the port_groups.csv next to it over the shipped ones."""
    return load_port_groups(os.path.join(os.path.dirname(str(path)), "port_groups.csv"))


def load_automations(path: str | Path, groups: PortGroups | None = None) -> list[Automation]:
    """Read automations.ini; returns [] when the file does not exist. Its conditions may name the Port Groups
    `groups` (default: groups_beside the file)."""
    path = str(path)
    if not os.path.isfile(path):
        return []
    groups = groups_beside(path) if groups is None else groups
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(path, encoding="utf-8")
    out: list[Automation] = []
    for name in cp.sections():
        s = cp[name]
        action = s.get("action", "").lower()
        if action not in ("tag", "exclude"):
            raise ValueError(f"[!] automations.ini [{name}]: action must be tag or exclude, not {action!r}")
        condition = s.get("condition", "").strip()
        if not condition:
            raise ValueError(f"[!] automations.ini [{name}]: missing condition")
        tag = s.get("tag", "").strip()
        if action == "tag":
            if not tag:
                raise ValueError(f"[!] automations.ini [{name}]: tag action requires a tag name")
            if not TAG_RE.match(tag):
                raise ValueError(f"[!] automations.ini [{name}]: invalid tag {tag!r}")
        try:
            parse_condition(condition, groups)
        except ParseError as e:
            raise ValueError(f"[!] automations.ini [{name}]: {e}") from None
        out.append(Automation(name, action, condition, tag))
    return out


def save_automations(path: str | Path, automations: list[Automation]) -> None:
    """Write automations.ini from a list of Automations."""
    cp = configparser.ConfigParser(interpolation=None)
    for a in automations:
        cp.add_section(a.name)
        cp.set(a.name, "action", a.action)
        cp.set(a.name, "condition", a.condition)
        if a.action == "tag" and a.tag:
            cp.set(a.name, "tag", a.tag)
    tmp = str(path) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        cp.write(fh)
    os.replace(tmp, str(path))


# ---------------------------------------------------------------- observation extraction


def extract_observations(inv: Inventory, scans: dict, policy: list[Rule] | None = None) -> list[dict]:
    """Build the flat list of observations from parsed scans.

    Each observation: {source, target, port, protocol, state, zone, machine, names, tag, source_names, from,
    cross, policy, pivot}. tag is a list[str] of manual tags (from Host.extra["tags"]); policy is the Flow
    Policy verdict of an OPEN observation ("undeclared" without a Flow Policy, "" when not OPEN); pivot is
    true on an OPEN observation of a Machine spanning several Zones (a Pivot Machine, as the report has it).
    """
    from segowl.policy import UNDECLARED, decide

    obs: list[dict] = []
    names: dict[str, tuple[str, ...]] = {}  # Machine -> its real names, when machine_names.csv joined several
    zones: dict[str, set[str]] = {}
    for h in inv.values():
        if h.joined:
            names[h.joined] = (*names.get(h.joined, (h.joined,)), h.name)
        zones.setdefault(h.machine, set()).add(h.zone)
    for src, scan_list in scans.items():
        if src not in inv:
            continue
        s = inv[src]
        self_machine = s.machine
        side = {"source": src, "source_names": {src, s.machine, s.name, *names.get(s.machine, ())} - {""}}
        side["from"] = s.zone
        for sc in scan_list:
            for dip, rec in sc.hosts.items():
                if dip not in inv:
                    continue
                dst = inv[dip]
                if dst.machine == self_machine:
                    continue
                tags = [t.strip() for t in dst.extra.get("tags", "").split(",") if t.strip()]
                base = side | {
                    "target": dip,
                    "zone": dst.zone,
                    "machine": dst.machine,
                    "names": names.get(dst.machine, ()),
                    "tag": tags,
                    "cross": dst.zone != s.zone,
                }
                for port, proto, state in rec.ports:
                    verdict = ""
                    if state == "open":
                        rule = decide(policy, s, dst, (port, proto)) if policy else None
                        verdict = UNDECLARED if rule is None else rule.action
                    obs.append(base | {"port": port, "protocol": proto, "state": state, "policy": verdict})
                # grouped ports (rec.rest): a state like "closed" covering a range of ports
                for proto, ranges, state in rec.rest:
                    obs.append(
                        base
                        | {
                            "port": 0,  # sentinel: grouped ports have no single port number
                            "ranges": ranges,
                            "protocol": proto,
                            "state": state,
                            "policy": "",
                            "_grouped": True,
                        }
                    )
    # Pivot Machines: several Zones, reached OPEN by some Source (analysis.pivot_machines)
    pivots = {o["machine"] for o in obs if o["state"] == "open" and len(zones[o["machine"]]) > 1}
    for o in obs:
        o["pivot"] = o["state"] == "open" and o["machine"] in pivots
    return obs


# ---------------------------------------------------------------- engine


@dataclass
class ExclusionStats:
    """Per-exclusion Automation: how many observations matched, and in which Zones."""

    automation: Automation
    match_count: int
    zones: set[str]


@dataclass
class AutomationResult:
    derived_tags: dict[str, set[str]]  # machine -> derived tags
    excluded: set[tuple[str, str, int, str]]  # (source, target, port, protocol) to exclude
    excluded_grouped: set[tuple[str, str, str]]  # (source, target, protocol) grouped-ports exclusions
    warnings: list[str]
    exclusion_stats: list[ExclusionStats] = field(default_factory=list)


def run_automations(
    automations: list[Automation],
    inv: Inventory,
    scans: dict,
    groups: PortGroups | None = None,
    policy: list[Rule] | None = None,
) -> AutomationResult:
    """Run all automations: tags first, then exclusions. Returns derived tags and exclusions. `groups`: the
    Port Groups the conditions name; `policy`: the Flow Policy (the `policy` field), on the raw observations.
    """
    observations = extract_observations(inv, scans, policy)
    derived_tags: dict[str, set[str]] = {}
    excluded: set[tuple[str, str, int, str]] = set()
    excluded_grouped: set[tuple[str, str, str]] = set()
    warnings: list[str] = []

    # phase 1: tag automations – chained (order in automations.ini matters)
    tag_autos = [a for a in automations if a.action == "tag"]
    for a in tag_autos:
        pred, _ = parse_condition(a.condition, groups)
        pred.bind(observations)
        matched_machines: set[str] = set()
        for obs in observations:
            if pred(obs):
                matched_machines.add(obs["machine"])
        if not matched_machines:
            continue
        for m in matched_machines:
            derived_tags.setdefault(m, set()).add(a.tag)
        for obs in observations:
            dt = derived_tags.get(obs["machine"])
            if dt:
                obs["tag"] = list(set(obs["tag"]) | dt)

    # phase 2: exclusion automations (derived tags visible)
    excl_autos = [a for a in automations if a.action == "exclude"]
    open_excluded = 0
    exclusion_stats: list[ExclusionStats] = []
    for a in excl_autos:
        pred, _ = parse_condition(a.condition, groups)
        pred.bind(observations)
        count = 0
        zones: set[str] = set()
        for obs in observations:
            if pred(obs):
                count += 1
                zones.add(obs["zone"])
                if obs.get("_grouped"):
                    excluded_grouped.add((obs["source"], obs["target"], obs["protocol"]))
                else:
                    excluded.add((obs["source"], obs["target"], obs["port"], obs["protocol"]))
                if obs["state"] == "open":
                    open_excluded += 1
        exclusion_stats.append(ExclusionStats(a, count, zones))

    if open_excluded:
        warnings.append(
            f"Exclusion Automations mask {open_excluded} open-port observation(s): "
            f"this hides Findings and Pivot Machines."
        )

    return AutomationResult(derived_tags, excluded, excluded_grouped, warnings, exclusion_stats)


def filter_scans(
    scans: dict[str, list[Scan]],
    result: AutomationResult,
) -> dict[str, list[Scan]]:
    """Return a copy of scans with excluded observations removed from HostRecords.

    Grouped-port exclusions (rec.rest / rec.ignored) are removed when the whole protocol
    is excluded for that (source, target) pair.
    """
    if not result.excluded and not result.excluded_grouped:
        return scans
    out: dict[str, list[Scan]] = {}
    for src, scan_list in scans.items():
        new_list = []
        for sc in scan_list:
            new_hosts: dict[str, HostRecord] = {}
            for dip, rec in sc.hosts.items():
                ports = [
                    (p, proto, st)
                    for p, proto, st in rec.ports
                    if (src, dip, p, proto) not in result.excluded
                ]
                rest = [
                    (proto, ranges, st)
                    for proto, ranges, st in rec.rest
                    if (src, dip, proto) not in result.excluded_grouped
                ]
                ignored = (
                    rec.ignored
                    if not any((src, dip, proto) in result.excluded_grouped for proto, _, _ in rec.rest)
                    else []
                )
                new_hosts[dip] = HostRecord(
                    state=rec.state,
                    name=rec.name,
                    ports=ports,
                    ignored=ignored,
                    rest=rest,
                )
            new_list.append(
                Scan(
                    path=sc.path,
                    source=sc.source,
                    command=sc.command,
                    started=sc.started,
                    start_ts=sc.start_ts,
                    pn=sc.pn,
                    coverage=sc.coverage,
                    hosts=new_hosts,
                )
            )
        out[src] = new_list
    return out


def had_observations(scans: dict[str, list[Scan]], inv: Inventory) -> set[tuple[str, str]]:
    """(source, target) pairs that had at least one port observation in the raw scans."""
    pairs: set[tuple[str, str]] = set()
    for src, scan_list in scans.items():
        if src not in inv:
            continue
        for sc in scan_list:
            for dip, rec in sc.hosts.items():
                if dip in inv and (rec.ports or rec.rest):
                    pairs.add((src, dip))
    return pairs
