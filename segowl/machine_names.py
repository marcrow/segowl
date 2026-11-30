"""Machine names: which inventory names are one Machine, from `machine_names.csv` (docs/adr/0006).

Naming Conventions (prefixes, suffixes) and the auditor's manual joins and separations. The inventory is
never rewritten: the joined Machines are recomputed from the files on each generation.
"""

from __future__ import annotations

import sys
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from segowl import csvfile

FILE = "machine_names.csv"
HEADER = """# Which inventory names are one Machine. Guide: docs/guide/machine-names.md
#   suffix;-adm                        srv001-adm is srv001
#   prefix;adm-                        adm-srv001 is srv001
#   same-machine;srv001;old-box-17     one Machine, shown as srv001
#   different-machines;web;web-adm     two Machines, whatever the affixes say
kind;name;other
"""
KINDS = ("suffix", "prefix", "same-machine", "different-machines")


def norm(name: str) -> str:
    """Names are compared ignoring case and DNS domain: `SRV001.corp.local` is `srv001`."""
    return name.strip().lower().split(".")[0]


@dataclass
class Rules:
    suffixes: list[str] = field(default_factory=list)
    prefixes: list[str] = field(default_factory=list)
    same: list[tuple[int, str, str]] = field(default_factory=list)  # (line, a, b), names normalised
    different: list[tuple[int, str, str]] = field(default_factory=list)


def parse(text: str) -> tuple[Rules, list[str]]:
    """The rules and the errors ("line N: ..."); an absent or empty file is no rule."""
    rules, errors = Rules(), []
    for n, row in csvfile.rows(text):
        kind, args = row[0].lower(), [c for c in row[1:] if c]
        if kind == "kind":
            continue
        if kind not in KINDS:
            errors.append(f"line {n}: unknown kind {row[0]!r} (expected {', '.join(KINDS)})")
        elif kind in ("suffix", "prefix"):
            if not args:
                errors.append(f"line {n}: {kind} without a value")
            else:
                (rules.suffixes if kind == "suffix" else rules.prefixes).append(args[0].lower())
        elif len(args) < 2:
            errors.append(f"line {n}: {kind} needs two names")
        else:
            (rules.same if kind == "same-machine" else rules.different).append(
                (n, norm(args[0]), norm(args[1]))
            )
    return rules, errors


def stem(name: str, rules: Rules) -> tuple[str, list[str]]:
    """`name` (normalised) with its affixes stripped repeatedly, never down to empty; the affixes used."""
    used, again = [], True
    while again:
        again = False
        for s in rules.suffixes:
            if name.endswith(s) and len(name) > len(s):
                name, again = name[: -len(s)], True
                used.append(f"suffix {s}")
        for p in rules.prefixes:
            if name.startswith(p) and len(name) > len(p):
                name, again = name[len(p) :], True
                used.append(f"prefix {p}")
    return name, used


@dataclass
class Machine:
    name: str
    names: dict[str, str]  # real name -> why it is in this Machine ("" when it bears the Machine's name)


@dataclass
class Resolution:
    machine_of: dict[str, str]  # real inventory name -> Machine name
    machines: dict[str, Machine]
    errors: list[str]

    @property
    def joined(self) -> list[Machine]:
        """Machines a rule made: several real names, or one renamed after its stem."""
        return [m for m in self.machines.values() if len(m.names) > 1 or m.name not in m.names]


def resolve(rules: Rules, names: Iterable[str]) -> Resolution:
    real = list(dict.fromkeys(n for n in names if n))
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        parent[find(a)] = find(b)

    keys = list(dict.fromkeys(norm(n) for n in real))
    why: dict[str, str] = {}
    stems: dict[str, str] = {}
    for k in keys:
        find(k)
        s, used = stem(k, rules)
        if not used:
            continue
        # different-machines cuts only that pair's affix join: web;web-adm kept apart, web-bck still joins web
        cut = next(
            (
                ln
                for ln, a, b in rules.different
                if (a == k and stem(b, rules)[0] == s) or (b == k and stem(a, rules)[0] == s)
            ),
            None,
        )
        if cut:
            why[k] = f"kept apart, line {cut}"
            continue
        union(k, s)
        stems[k], why[k] = s, " + ".join(used)
    for ln, a, b in rules.same:
        union(a, b)
        for k in (a, b):
            why[k] = f"same-machine, line {ln}"
    errors = []
    for ln, a, b in rules.different:
        if find(a) == find(b):
            lines = [str(x) for x, sa, _ in rules.same if find(sa) == find(a)]
            errors.append(
                f"line {ln}: different-machines {a};{b} contradicts same-machine line {', '.join(lines)}"
            )
    # the Machine's name: the first name of its first same-machine line, else the stem, else the real name
    shown: dict[str, str] = {}
    for _, a, _ in sorted(rules.same):
        shown.setdefault(find(a), a)
    for k in keys:
        if k in stems:
            shown.setdefault(find(k), stems[k])
    groups: dict[str, list[str]] = {}
    for n in real:
        groups.setdefault(find(norm(n)), []).append(n)
    machine_of, machines = {}, {}
    for root, members in groups.items():
        name = shown.get(root) or (members[0] if len(members) == 1 else norm(members[0]))
        machines[name] = Machine(name, {n: _why(n, name, why) for n in members})
        machine_of.update(dict.fromkeys(members, name))
    return Resolution(machine_of, machines, errors)


def _why(n: str, machine: str, why: dict[str, str]) -> str:
    """Why real name `n` is in `machine`: "" when it bears the Machine name, unless kept apart."""
    w = why.get(norm(n), "")
    if machine in (n, norm(n)):
        return w if w.startswith("kept apart") else ""
    return w or "same name"


def load(path: str | Path, names: Iterable[str]) -> Resolution:
    """The inventory names resolved to Machines; exits on an invalid file, as the other loaders do."""
    rules, errors = parse(csvfile.read(path))
    res = resolve(rules, names)
    if errors or res.errors:
        sys.exit("\n".join(f"[!] {path}: {e}" for e in errors + res.errors))
    return res


# ---------------------------------------------------------------- writer (app): line level, comments kept
def add_line(text: str, line: str) -> str:
    """`text` with `line` appended; a new file starts with the help header."""
    if not text.strip():
        text = HEADER
    return text.rstrip("\n") + "\n" + line + "\n"


def remove_lines(text: str, numbers: Iterable[int]) -> str:
    drop = set(numbers)
    return "".join(x for i, x in enumerate(text.splitlines(keepends=True), 1) if i not in drop)


# ---------------------------------------------------------------- gestures (app): Join and Separate, inverses
def _check(text: str, names: list[str]) -> Resolution:
    rules, errors = parse(text)
    res = resolve(rules, names)
    if errors or res.errors:
        raise ValueError("Refused: machine_names.csv would not load (" + "; ".join(errors + res.errors) + ")")
    return res


def _machine(res: Resolution, x: str) -> str:
    """The Machine of `x`, a real name (any spelling) or a Machine name."""
    if x in res.machines:
        return x
    return next((m for n, m in res.machine_of.items() if norm(n) == norm(x)), norm(x))


def _members(res: Resolution, m: str) -> set[str]:
    return {norm(n) for n in res.machines[m].names} | {norm(m)} if m in res.machines else {norm(m)}


def _line(text: str, n: int) -> str:
    return text.splitlines()[n - 1].strip()


def join(text: str, names: Iterable[str], name: str, target: str) -> tuple[str, list[str]]:
    """`name`'s Machine joined to `target`'s: drops a different-machines line between them, else writes
    same-machine;<target Machine>;<name>. The new text and the lines removed (−) / written (+)."""
    names = list(names)
    res = _check(text, names)
    mt, mn = _machine(res, target), _machine(res, name)
    if mt == mn:
        raise ValueError(f"{name} is already in Machine {mt}")
    t_set, n_set = _members(res, mt), _members(res, mn)
    rules, _ = parse(text)
    cut = [ln for ln, a, b in rules.different if {a, b} & t_set and {a, b} & n_set]
    log = [f"− {_line(text, ln)}" for ln in cut]
    text = remove_lines(text, cut)
    res = _check(text, names)
    if _machine(res, name) != _machine(res, target):
        line = f"same-machine;{mt};{norm(name)}"
        text = add_line(text, line)
        log.append(f"+ {line}")
        _check(text, names)
    return text, log


def separate(text: str, names: Iterable[str], name: str) -> tuple[str, list[str], list[str]]:
    """`name` out of its Machine: drops its same-machine lines, and if an affix still joins it writes
    different-machines;<stem>;<name>. The new text, the lines removed/written, the other names split off."""
    names = list(names)
    res0 = _check(text, names)
    k, before = norm(name), _machine(res0, name)
    rules, _ = parse(text)
    drop = [ln for ln, a, b in rules.same if k in (a, b)]
    log = [f"− {_line(text, ln)}" for ln in drop]
    text = remove_lines(text, drop)
    res = _check(text, names)
    if _machine(res, name) in {m.name for m in res.joined}:  # still joined: by an affix
        s, used = stem(k, parse(text)[0])
        if not used:
            raise ValueError(
                f"{name} is {before} (same name, case and domain ignored): rename it in the inventory"
            )
        line = f"different-machines;{s};{k}"
        text = add_line(text, line)
        log.append(f"+ {line}")
        res = _check(text, names)
    # a chain split: the names that leave the Machine's largest remaining part with it
    others = [n for n in names if norm(n) != k and res0.machine_of[n] == before]
    parts = Counter(res.machine_of[n] for n in others)
    main = before if before in parts else (parts.most_common(1)[0][0] if parts else "")
    return text, log, [n for n in others if res.machine_of[n] != main]


# ---------------------------------------------------------------- the app's live preview (Machine names tab)
def preview(text: str, rows: list[dict]) -> dict:
    """What `text` declares and joins, for inventory `rows` ({ip, zone, name}): the rules with their line
    numbers (and, for an affix, how many names it strips), the joined Machines with their Interfaces and why
    each name is in, the errors. Never exits: an invalid draft is shown, not refused."""
    rules, errors = parse(text)
    names = [r["name"] for r in rows if r.get("name")]
    res = resolve(rules, names)
    lines = text.splitlines()
    used = Counter(a for k in {norm(n) for n in names} for a in set(stem(k, rules)[1]))
    out: dict = {"suffix": [], "prefix": [], "same": [], "different": []}
    for n, row in csvfile.rows(text):
        kind = row[0].lower()
        if kind in ("suffix", "prefix") and len(row) > 1:
            v = row[1].lower()
            out[kind].append({"line": n, "text": lines[n - 1].strip(), "v": v, "hits": used[f"{kind} {v}"]})
        elif kind in ("same-machine", "different-machines") and len(row) > 2:
            key = "same" if kind == "same-machine" else "different"
            out[key].append({"line": n, "text": lines[n - 1].strip(), "a": norm(row[1]), "b": norm(row[2])})
    machines = []
    for m in res.joined:
        members = [
            {"ip": r["ip"], "zone": r.get("zone", ""), "name": r["name"], "why": m.names[r["name"]]}
            for r in rows
            if r.get("name") in m.names
        ]
        zones = list(dict.fromkeys(x["zone"] for x in members))
        machines.append({"name": m.name, "zones": zones, "members": members})
    known = {norm(n) for n in names} | {stem(norm(n), rules)[0] for n in names}
    warnings = [
        f"line {ln}: {x} is in no inventory name"
        for ln, a, b in rules.same + rules.different
        for x in (a, b)
        if x not in known
    ]
    n_machines = len(res.machines) + sum(1 for r in rows if not r.get("name"))
    why = {n: why for m in res.machines.values() for n, why in m.names.items()}
    return {
        "rules": out,
        "errors": errors + res.errors,
        "warnings": warnings,  # a rule naming no inventory name: a typo, or a Machine renamed since
        "machines": sorted(machines, key=lambda x: x["name"]),
        "interfaces": len(rows),
        "n_machines": n_machines,
        "zones": sorted({r.get("zone", "") for r in rows} - {""}),  # the app's Zone colour order
        "all": sorted(res.machines),  # every Machine name, for the Inventory's Join search (06)
        "machine_of": {r["ip"]: res.machine_of[r["name"]] for r in rows if r.get("name")},
        "why_of": {r["ip"]: why[r["name"]] for r in rows if r.get("name")},
    }
