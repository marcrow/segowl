"""Host matrix, zone aggregation and target exposure built from the parsed scans."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cached_property

from segowl.inventory import Inventory, ordered_ips
from segowl.nmap import HostRecord, Scan
from segowl.policy import DENY, UNDECLARED, Rule, decide, worst
from segowl.port_groups import HIGHLIGHT, PortGroups
from segowl.ports import Port, in_port_set, merge_ranges, overlaps
from segowl.verdict import ALIVE, BLOCK, EXCLUDED, NODATA, OPEN, REACH, Cell, classify

Row = dict[str, Cell]  # target ip -> verdict cell
Matrix = dict[str, Row]  # source ip -> row
Exposure = dict[
    str, tuple[list[tuple[str, list[Port]]], list[str]]
]  # target -> (OPEN sources, REACH sources)
Observation = tuple[Scan, HostRecord]  # what one Scan saw of one target


def _conflicts(observations: list[Observation]) -> dict[tuple[int, str], dict[str, str]]:
    """Ports on which the Scans disagree, with each Scan's state.

    ponytail: only ports some Scan lists explicitly; a grouped-range change (closed -> filtered on
    ports nobody lists) is not flagged, add a range comparison if that case matters.
    """
    listed = {(p, proto) for _, rec in observations for p, proto, _ in rec.ports}
    out = {}
    for port, proto in sorted(listed):
        states = {sc.name: st for sc, rec in observations if (st := rec.state_of(port, proto)) is not None}
        if len(set(states.values())) > 1:
            out[(port, proto)] = states
    return out


def source_view_cell(observations: list[Observation], force_pn: bool = False) -> Cell:
    """Combines a Source's Scans of one target: the most permissive state wins (ADR-0001)."""
    if not observations:
        return Cell()
    cells = [classify(rec, force_pn or sc.pn) for sc, rec in observations]
    tested: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for sc, _ in observations:
        for proto, ranges in (sc.coverage or {}).items():
            tested[proto] += ranges
    return Cell(
        verdict=max(c.verdict for c in cells),
        open_ports=sorted({p for c in cells for p in c.open_ports}),
        scans=[sc.name for sc, _ in observations],
        conflicts=_conflicts(observations),
        tested={proto: merge_ranges(r) for proto, r in tested.items()},
        coverage_known=all(sc.coverage is not None for sc, _ in observations),
    )


def build_matrix(
    inv: Inventory, scans: dict[str, list[Scan]], force_pn: bool = False
) -> tuple[Matrix, list[str], list[str], int]:
    """Source Views of every scanned Source.

    Returns (matrix, reachable IPs outside the inventory, -Pn Scan count).
    """
    matrix: Matrix = {}
    unknown: set[str] = set()
    for src in inv:
        if src not in scans:
            continue
        src_scans = scans[src]  # oldest first (analyze sorts them)
        self_ips = {ip for ip, h in inv.items() if h.machine == inv[src].machine}
        for sc in src_scans:
            for dip, rec in sc.hosts.items():
                if dip not in inv and classify(rec, force_pn or sc.pn).verdict >= ALIVE:
                    unknown.add(dip)
        matrix[src] = {
            dst: source_view_cell([(sc, sc.hosts[dst]) for sc in src_scans if dst in sc.hosts], force_pn)
            for dst in inv
            if dst not in self_ips
        }
    pn_count = sum(1 for src in matrix for sc in scans[src] if force_pn or sc.pn)
    return matrix, sorted(unknown), pn_count


@dataclass
class ZoneAgg:
    verdict: int = NODATA  # the most permissive verdict of the pairs
    open_ports: set[Port] = field(default_factory=set)
    excluded_ports: set[Port] = field(default_factory=set)
    pass_pairs: int = 0  # pairs at that verdict
    total_pairs: int = 0


ZoneMatrix = dict[tuple[str, str], ZoneAgg]


def aggregate_zones(matrix: Matrix, inv: Inventory) -> ZoneMatrix:
    agg: ZoneMatrix = defaultdict(ZoneAgg)
    has_excluded: set[tuple[str, str]] = set()
    for s, row in matrix.items():
        zs = inv[s].zone
        for d, c in row.items():
            key = (zs, inv[d].zone)
            a = agg[key]
            a.total_pairs += 1
            if c.verdict > a.verdict:
                a.verdict, a.pass_pairs = c.verdict, 0
            if c.verdict == a.verdict:
                a.pass_pairs += 1
            a.open_ports.update(c.open_ports)
            a.excluded_ports.update(c.excluded_ports)
            if c.verdict == EXCLUDED:
                has_excluded.add(key)
    for key in has_excluded:
        a = agg[key]
        if a.verdict == NODATA:
            a.verdict = EXCLUDED
    return agg


def target_exposure(matrix: Matrix, inv: Inventory) -> Exposure:
    """For each target: OPEN sources (with ports) and REACH sources."""
    exp: Exposure = {}
    for d in inv:
        opens, reach = [], []
        for s, row in matrix.items():
            c = row.get(d)
            if not c:
                continue
            if c.verdict == OPEN:
                opens.append((s, c.open_ports))
            elif c.verdict == REACH:
                reach.append(s)
        exp[d] = (opens, reach)
    return exp


# machine -> [(source ip, reached interface ip, open ports)]
Pivots = dict[str, list[tuple[str, str, list[Port]]]]


def pivot_machines(matrix: Matrix, inv: Inventory) -> Pivots:
    """Machines spanning several Zones and reached OPEN: one-hop paths from the Source's Zone to their others.

    ponytail: one hop only; chain pivots (A reaches M1 which reaches M2) if an engagement needs it.
    """
    zones_of: dict[str, set[str]] = defaultdict(set)
    for h in inv.values():
        zones_of[h.machine].add(h.zone)
    out: Pivots = defaultdict(list)
    for s, row in matrix.items():
        for d, c in row.items():
            if c.verdict == OPEN and len(zones_of[inv[d].machine]) > 1:
                out[inv[d].machine].append((s, d, c.open_ports))
    return dict(out)


@dataclass
class Rebound:
    """From a Pivot Machine into one of its Zones: what a Source Zone landing there gains by the rebound."""

    into: str  # the Zone
    through: str  # the Machine's Interface in that Zone
    others: list[str]  # the other Interfaces of that Zone
    gain: dict[str, list[str]]  # Source Zone -> Interfaces of `others` it does not reach OPEN directly

    def bypass(self, zone: str) -> bool:
        """The rebound adds everything: that Source Zone reaches nothing else in this Zone directly."""
        return bool(self.others) and len(self.gain[zone]) == len(self.others)


def rebounds(
    matrix: Matrix, inv: Inventory, machine: str, hits: list[tuple[str, str, list[Port]]]
) -> list[Rebound]:
    """For each Interface of a Pivot Machine, the Source Zones that land in its Zone through another Interface
    of the Machine, and the Interfaces of that Zone the rebound adds to what they reach directly."""
    out = []
    for ip in ordered_ips(inv):
        if inv[ip].machine != machine:
            continue
        x = inv[ip].zone
        froms = sorted({inv[s].zone for s, d, _ in hits if inv[d].zone != x} - {x})
        if not froms:
            continue
        others = [i for i in ordered_ips(inv) if inv[i].zone == x and inv[i].machine != machine]
        gain = {}
        for z in froms:
            direct = {
                d
                for s, row in matrix.items()
                if inv[s].zone == z
                for d, c in row.items()
                if c.verdict == OPEN
            }
            gain[z] = [i for i in others if i not in direct]
        out.append(Rebound(x, ip, others, gain))
    return out


def _comparable(a: Cell, b: Cell) -> bool:
    """Both directions tested some common ports (or a non-XML Scan leaves it unknown)."""
    if not (a.coverage_known and b.coverage_known):
        return True
    return any(overlaps(r, b.tested.get(proto, [])) for proto, r in a.tested.items())


def asymmetries(matrix: Matrix) -> list[tuple[str, str]]:
    """(a, b) where a -> b passes (OPEN/REACHABLE) but b -> a is BLOCKED, both being Sources."""
    out = []
    for a, row in matrix.items():
        for b, ab in row.items():
            ba = matrix.get(b, {}).get(a)
            if ba and ab.verdict >= REACH and ba.verdict == BLOCK and _comparable(ab, ba):
                out.append((a, b))
    return out


@dataclass
class Analysis:
    """Everything the renderers need, computed once from the inventory and the Scans."""

    inv: Inventory
    scans: dict[str, list[Scan]]  # source ip -> its Scans, oldest first
    orphan: list[str]  # ignored scans: source folder / file name that is not an inventory IP
    matrix: Matrix
    missing: list[str]  # declared Sources (a scans/<ip>/ folder) without any Scan
    unknown: list[str]  # reachable IPs outside the inventory
    pn_count: int
    agg: ZoneMatrix
    exp: Exposure
    port_groups: PortGroups = field(default_factory=dict)
    force_pn: bool = False
    policy: list[Rule] | None = None  # None = no Flow Policy: no Findings, no policy colouring
    excluded: dict[str, list[str]] = field(default_factory=dict)  # source ip -> parked scan files, not read
    labels: list[tuple[str, ...]] = field(default_factory=list)  # Port Labels (scan_profiles.load_labels)
    # machine -> derived tags from Automations
    derived_tags: dict[str, set[str]] = field(default_factory=dict)
    automation_warnings: list[str] = field(default_factory=list)  # warnings from Automation evaluation
    exclusion_stats: list = field(default_factory=list)  # ExclusionStats from run_automations
    _scan_rows: dict[str, Row] = field(default_factory=dict, init=False, repr=False, compare=False)

    @cached_property
    def ordered_ips(self) -> list[str]:
        return ordered_ips(self.inv)

    @cached_property
    def sources(self) -> list[str]:
        return [ip for ip in self.ordered_ips if ip in self.matrix]

    @cached_property
    def zone_palette(self) -> dict[str, tuple[str, str, str]]:
        from segowl.render.common import zone_palette  # local: render.common imports analysis

        return zone_palette(self.inv)

    @cached_property
    def machine_palette(self) -> dict[str, tuple[str, str, str]]:
        from segowl.render.common import machine_palette  # local: render.common imports analysis

        return machine_palette(self.inv)

    def in_group(self, group: str) -> Callable[[Port], bool]:
        port_set = self.port_groups.get(group, {})
        return lambda port: in_port_set(port, port_set)

    def scan_row(self, scan: Scan) -> Row:
        """What one Scan alone saw of the inventory (Self excluded): the unit of a Scan Diff. Memoised: the
        report asks it once per table row."""
        if scan.path not in self._scan_rows:
            targets = self.matrix[scan.source]
            self._scan_rows[scan.path] = {
                d: source_view_cell([(scan, rec)], self.force_pn)
                for d, rec in scan.hosts.items()
                if d in targets
            }
        return self._scan_rows[scan.path]

    @cached_property
    def decisions(self) -> dict[tuple[str, str, Port], Rule | None]:
        """(source, target, open port) -> the deciding rule (None = Undeclared); empty without a policy."""
        if self.policy is None:
            return {}
        return {
            (s, d, p): decide(self.policy, self.inv[s], self.inv[d], p)
            for s, row in self.matrix.items()
            for d, c in row.items()
            for p in c.open_ports
        }

    def flow_status(self, s: str, d: str, port: Port) -> str:
        rule = self.decisions[(s, d, port)]
        return UNDECLARED if rule is None else rule.action

    @cached_property
    def findings(self) -> list[tuple[str, str, Port, Rule]]:
        """Observed flows the Flow Policy explicitly denies."""
        return [(s, d, p, r) for (s, d, p), r in self.decisions.items() if r is not None and r.action == DENY]

    @cached_property
    def denied(self) -> dict[tuple[str, str], set[Port]]:
        """(source, target) -> the open ports the Flow Policy denies (the ports of its Findings)."""
        out: dict[tuple[str, str], set[Port]] = defaultdict(set)
        for s, d, p, _ in self.findings:
            out[(s, d)].add(p)
        return dict(out)

    @cached_property
    def zone_denied(self) -> dict[tuple[str, str], set[Port]]:
        out: dict[tuple[str, str], set[Port]] = defaultdict(set)
        for (s, d), ports in self.denied.items():
            out[(self.inv[s].zone, self.inv[d].zone)] |= ports
        return dict(out)

    @cached_property
    def undeclared(self) -> list[tuple[str, str, Port]]:
        return [(s, d, p) for (s, d, p), r in self.decisions.items() if r is None]

    @cached_property
    def masked_findings(self) -> list[tuple[str, str, Port, Rule]]:
        """Findings that would exist without exclusions: excluded ports the Flow Policy denies."""
        if self.policy is None:
            return []
        return [
            (s, d, p, r)
            for s, row in self.matrix.items()
            for d, c in row.items()
            for p in c.excluded_ports
            if (r := decide(self.policy, self.inv[s], self.inv[d], p)) is not None and r.action == DENY
        ]

    @cached_property
    def masked_undeclared(self) -> list[tuple[str, str, Port]]:
        """Undeclared flows that would exist without exclusions."""
        if self.policy is None:
            return []
        return [
            (s, d, p)
            for s, row in self.matrix.items()
            for d, c in row.items()
            for p in c.excluded_ports
            if decide(self.policy, self.inv[s], self.inv[d], p) is None
        ]

    def pair_status(self, matrix: Matrix) -> dict[tuple[str, str], str]:
        """Worst policy status of the OPEN flows of each (source, target) pair; empty without a policy."""
        if self.policy is None:
            return {}
        out = {}
        for s, row in matrix.items():
            for d, c in row.items():
                if status := worst([self.flow_status(s, d, p) for p in c.open_ports]):
                    out[(s, d)] = status
        return out

    def zone_status(self, matrix: Matrix) -> dict[tuple[str, str], str]:
        by_zone: dict[tuple[str, str], list[str]] = defaultdict(list)
        for (s, d), status in self.pair_status(matrix).items():
            by_zone[(self.inv[s].zone, self.inv[d].zone)].append(status)
        return {k: worst(v) for k, v in by_zone.items()}

    @cached_property
    def pivots(self) -> Pivots:
        return pivot_machines(self.matrix, self.inv)

    @cached_property
    def asymmetries(self) -> list[tuple[str, str]]:
        return asymmetries(self.matrix)

    @property
    def highlight(self) -> Callable[[Port], bool]:
        """Ports to highlight in every view (the admin Port Group)."""
        return self.in_group(HIGHLIGHT)


def analyze(
    inv: Inventory,
    scans: dict[str, list[Scan]],
    orphan: list[str],
    force_pn: bool = False,
    port_groups: PortGroups | None = None,
    policy: list[Rule] | None = None,
    excluded: dict[str, list[str]] | None = None,
    declared: list[str] | None = None,
    labels: list[tuple[str, ...]] | None = None,
    automations: list | None = None,
) -> Analysis:
    """declared: the Sources the Mission declares (nmap.discover_declared); those without a Scan are a gap."""
    scans = {src: sorted(v, key=lambda sc: (sc.start_ts, sc.name)) for src, v in scans.items()}
    derived_tags: dict[str, set[str]] = {}
    auto_warnings: list[str] = []
    excl_stats: list = []
    effective_scans = scans
    if automations:
        from segowl.automations import filter_scans, had_observations, run_automations

        result = run_automations(automations, inv, scans, port_groups, policy)
        derived_tags = result.derived_tags
        auto_warnings = result.warnings
        excl_stats = result.exclusion_stats
        had_obs = had_observations(scans, inv)
        effective_scans = filter_scans(scans, result)
    matrix, unknown, pn_count = build_matrix(inv, effective_scans, force_pn)
    # EXCLUDED verdict: pairs that had observations but now classify as NODATA
    if automations:
        raw_matrix, _, _ = build_matrix(inv, scans, force_pn)
        for s, row in matrix.items():
            raw_row = raw_matrix.get(s, {})
            for d, c in row.items():
                raw = raw_row.get(d)
                if raw is None:
                    continue
                if c.verdict <= NODATA and (s, d) in had_obs:
                    c.verdict = EXCLUDED
                ep = sorted(set(raw.open_ports) - set(c.open_ports))
                if ep:
                    c.excluded_ports = ep
                if raw.verdict != c.verdict:
                    c.was = raw.verdict
    return Analysis(
        inv=inv,
        scans=effective_scans,
        orphan=orphan,
        matrix=matrix,
        missing=sorted(set(declared or []) - set(scans)),
        unknown=unknown,
        pn_count=pn_count,
        agg=aggregate_zones(matrix, inv),
        exp=target_exposure(matrix, inv),
        port_groups=port_groups or {},
        force_pn=force_pn,
        policy=policy,
        excluded=excluded or {},
        labels=labels or [],
        derived_tags=derived_tags,
        automation_warnings=auto_warnings,
        exclusion_stats=excl_stats,
    )
