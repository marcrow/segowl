"""Machine names: which inventory names are one Machine, from `machine_names.csv` (docs/adr/0006).

Naming Conventions (prefixes, suffixes) and the auditor's manual joins and separations. The inventory is
never rewritten: the joined Machines are recomputed from the files on each generation.
"""

from __future__ import annotations

import sys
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
        machines[name] = Machine(
            name, {n: "" if name in (n, norm(n)) else why.get(norm(n), "same name") for n in members}
        )
        machine_of.update(dict.fromkeys(members, name))
    return Resolution(machine_of, machines, errors)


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
