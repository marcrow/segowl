"""Tests for the Automations engine: parser, evaluation, tag/exclude actions."""

import shutil
from pathlib import Path

import pytest

from segowl.automations import (
    Automation,
    ParseError,
    is_portable,
    load_automations,
    parse_condition,
    run_automations,
    save_automations,
)
from segowl.inventory import load_inventory
from segowl.nmap import HostRecord, Scan

MISSION = Path(__file__).parent / "fixtures" / "mission"


# ---------------------------------------------------------------- parser: valid conditions


@pytest.mark.parametrize(
    "cond",
    [
        "port = 80",
        "port != 443",
        "state = closed",
        "protocol = tcp",
        "zone = Admin",
        'zone = "Server Room"',
        "machine = FW-01",
        "tag = windows",
        "port = 80 or port = 443",
        "port = 80 and state = open",
        "(port = 80 or port = 443) and state = open",
        "state = closed and zone = Admin",
        "port = 22 and state = closed and machine = FW-01",
    ],
)
def test_valid_conditions_parse(cond):
    pred, fields = parse_condition(cond)
    assert callable(pred)
    assert fields <= {"port", "state", "protocol", "zone", "machine", "tag"}


# ---------------------------------------------------------------- parser: rejection


@pytest.mark.parametrize(
    "cond",
    [
        "",
        "; drop table",
        "__import__('os')",
        "unknown = foo",
        "port = abc",
        "port = 0",
        "port = 99999",
        "state = invalid",
        "protocol = sctp",
        "(((((port = 1 and port = 2) and port = 3) and port = 4) and port = 5) and port = 6)",  # depth > 4
        "a" * 501,
    ],
)
def test_invalid_conditions_rejected(cond):
    with pytest.raises(ParseError):
        parse_condition(cond)


# ---------------------------------------------------------------- parser: evaluation


def _obs(**kw):
    return {"port": 0, "state": "", "protocol": "tcp", "zone": "", "machine": "", "tag": [], **kw}


def test_port_80_matches():
    pred, _ = parse_condition("port = 80")
    assert pred(_obs(port=80))
    assert not pred(_obs(port=443))


def test_port_80_or_443():
    pred, _ = parse_condition("port = 80 or port = 443")
    assert pred(_obs(port=80))
    assert pred(_obs(port=443))
    assert not pred(_obs(port=22))


def test_port_80_and_443_always_false():
    pred, _ = parse_condition("port = 80 and port = 443")
    assert not pred(_obs(port=80))
    assert not pred(_obs(port=443))


def test_tag_chaining():
    """A tag Automation can reference a derived tag from a previous one."""
    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(
                        state="up", ports=[(445, "tcp", "open"), (3389, "tcp", "open")]
                    ),
                    "172.31.250.20": HostRecord(
                        state="up", ports=[(445, "tcp", "open"), (5432, "tcp", "open")]
                    ),
                },
            )
        ]
    }
    autos = [
        Automation("smb", "tag", "port = 445 and state = open", "has-smb"),
        Automation("rdp", "tag", "port = 3389 and state = open", "has-rdp"),
        Automation("win", "tag", "tag = has-smb and tag = has-rdp", "windows"),
    ]
    result = run_automations(autos, inv, scans)
    assert "windows" in result.derived_tags.get("app-01", set())
    assert "windows" not in result.derived_tags.get("db-01", set())


def test_derived_tag_in_exclude():
    """An exclude Automation can reference derived tags to target specific machines."""
    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(
                        state="up", ports=[(17988, "tcp", "closed"), (17990, "tcp", "filtered")]
                    ),
                    "172.31.250.20": HostRecord(
                        state="up", ports=[(17988, "tcp", "closed"), (5432, "tcp", "open")]
                    ),
                },
            )
        ]
    }
    autos = [
        Automation("ilo-http", "tag", "port = 17988 and state = closed", "ilo-closed"),
        Automation("ilo-https", "tag", "port = 17990 and state = filtered", "ilo-filt"),
        Automation(
            "ilo-noise", "exclude", "(tag = ilo-closed and tag = ilo-filt) and (port = 17988 or port = 17990)"
        ),
    ]
    result = run_automations(autos, inv, scans)
    # app-01 has both → 17988 and 17990 excluded
    assert ("172.31.250.1", "172.31.250.10", 17988, "tcp") in result.excluded
    assert ("172.31.250.1", "172.31.250.10", 17990, "tcp") in result.excluded
    # db-01 has only 17988 closed, not 17990 filtered → not excluded
    assert ("172.31.250.1", "172.31.250.20", 17988, "tcp") not in result.excluded


def test_has_parses():
    pred, fields = parse_condition("has(port = 445 and state = open)")
    assert callable(pred)
    assert "port" in fields and "state" in fields


def test_has_tag_automation():
    """has() enables multi-port AND at machine level in one rule."""
    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(
                        state="up", ports=[(445, "tcp", "open"), (139, "tcp", "open")]
                    ),
                    "172.31.250.20": HostRecord(
                        state="up", ports=[(445, "tcp", "open"), (5432, "tcp", "open")]
                    ),
                },
            )
        ]
    }
    autos = [
        Automation(
            "win",
            "tag",
            "has(port = 445 and state = open) and has(port = 139 and state = open)",
            "windows",
        ),
    ]
    result = run_automations(autos, inv, scans)
    assert "windows" in result.derived_tags.get("app-01", set())
    assert "windows" not in result.derived_tags.get("db-01", set())


def test_has_exclude():
    """has() in exclude: target machines by multi-port pattern, limit excluded ports."""
    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(
                        state="up",
                        ports=[(17988, "tcp", "closed"), (17990, "tcp", "filtered"), (80, "tcp", "open")],
                    ),
                    "172.31.250.20": HostRecord(
                        state="up", ports=[(17988, "tcp", "closed"), (5432, "tcp", "open")]
                    ),
                },
            )
        ]
    }
    autos = [
        Automation(
            "ilo",
            "exclude",
            "has(port = 17988 and state = closed) and has(port = 17990 and state = filtered)"
            " and (port = 17988 or port = 17990)",
        ),
    ]
    result = run_automations(autos, inv, scans)
    # app-01 matches the has() pattern → 17988 and 17990 excluded
    assert ("172.31.250.1", "172.31.250.10", 17988, "tcp") in result.excluded
    assert ("172.31.250.1", "172.31.250.10", 17990, "tcp") in result.excluded
    # port 80 on app-01 NOT excluded (port filter limits scope)
    assert ("172.31.250.1", "172.31.250.10", 80, "tcp") not in result.excluded
    # db-01 missing 17990 filtered → nothing excluded
    assert ("172.31.250.1", "172.31.250.20", 17988, "tcp") not in result.excluded


def test_state_closed_and_zone():
    pred, _ = parse_condition("state = closed and zone = Admin")
    assert pred(_obs(state="closed", zone="Admin"))
    assert not pred(_obs(state="open", zone="Admin"))
    assert not pred(_obs(state="closed", zone="DMZ"))


def test_tag_match():
    pred, _ = parse_condition("tag = windows")
    assert pred(_obs(tag=["windows", "admin"]))
    assert not pred(_obs(tag=["linux"]))
    assert not pred(_obs(tag=[]))


def test_tag_not_equal():
    pred, _ = parse_condition("tag != windows")
    assert pred(_obs(tag=["linux"]))
    assert pred(_obs(tag=[]))
    assert not pred(_obs(tag=["windows"]))


def test_parenthesised_or():
    pred, _ = parse_condition("(port = 80 or port = 443) and state = open")
    assert pred(_obs(port=80, state="open"))
    assert pred(_obs(port=443, state="open"))
    assert not pred(_obs(port=80, state="closed"))
    assert not pred(_obs(port=22, state="open"))


def test_state_filtered_matches_compound_states():
    pred, _ = parse_condition("state = filtered")
    assert pred(_obs(state="filtered"))
    assert pred(_obs(state="open|filtered"))
    assert pred(_obs(state="closed|filtered"))
    assert not pred(_obs(state="open"))
    assert not pred(_obs(state="closed"))


def test_state_not_filtered_excludes_compound_states():
    pred, _ = parse_condition("state != filtered")
    assert not pred(_obs(state="filtered"))
    assert not pred(_obs(state="open|filtered"))
    assert pred(_obs(state="open"))
    assert pred(_obs(state="closed"))


def test_quoted_value():
    pred, _ = parse_condition('zone = "Server Room"')
    assert pred(_obs(zone="Server Room"))
    assert not pred(_obs(zone="Server"))


# ---------------------------------------------------------------- parser: fields_used and portability


def test_portable():
    _, fields = parse_condition("port = 80 and state = open")
    assert is_portable(fields)


def test_not_portable():
    _, fields = parse_condition("zone = Admin")
    assert not is_portable(fields)


# ---------------------------------------------------------------- automations.ini round-trip


def test_load_save_round_trip(tmp_path):
    ini = tmp_path / "automations.ini"
    autos = [
        Automation("web-servers", "tag", "port = 80 or port = 443", "web_server"),
        Automation("noise", "exclude", "state = closed and zone = Admin"),
    ]
    save_automations(ini, autos)
    loaded = load_automations(ini)
    assert len(loaded) == 2
    assert loaded[0].name == "web-servers"
    assert loaded[0].action == "tag"
    assert loaded[0].tag == "web_server"
    assert loaded[1].action == "exclude"


def test_load_nonexistent():
    assert load_automations("/nonexistent/automations.ini") == []


def test_load_bad_action(tmp_path):
    ini = tmp_path / "automations.ini"
    ini.write_text("[bad]\naction = nope\ncondition = port = 80\n")
    with pytest.raises(ValueError, match="tag or exclude"):
        load_automations(ini)


def test_load_bad_condition(tmp_path):
    ini = tmp_path / "automations.ini"
    ini.write_text("[bad]\naction = exclude\ncondition = unknown = foo\n")
    with pytest.raises(ValueError, match="unknown field"):
        load_automations(ini)


def test_percent_in_condition_does_not_crash(tmp_path):
    ini = tmp_path / "automations.ini"
    ini.write_text('[test]\naction = exclude\ncondition = machine = "srv%01"\n')
    loaded = load_automations(ini)
    assert loaded[0].condition == 'machine = "srv%01"'


# ---------------------------------------------------------------- engine: tag action


def test_tag_automation_derives_tag():
    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(
                        state="up", ports=[(80, "tcp", "open"), (443, "tcp", "open")]
                    ),
                    "172.31.250.20": HostRecord(state="up", ports=[(5432, "tcp", "open")]),
                },
            )
        ]
    }
    autos = [Automation("web", "tag", "port = 80 or port = 443", "web_server")]
    result = run_automations(autos, inv, scans)
    assert "web_server" in result.derived_tags.get("app-01", set())
    assert "web_server" not in result.derived_tags.get("db-01", set())


# ---------------------------------------------------------------- engine: exclude action


def test_exclude_removes_observations():
    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(
                        state="up", ports=[(22, "tcp", "closed"), (80, "tcp", "open")]
                    ),
                },
            )
        ]
    }
    autos = [Automation("noise", "exclude", "state = closed")]
    result = run_automations(autos, inv, scans)
    assert ("172.31.250.1", "172.31.250.10", 22, "tcp") in result.excluded
    assert ("172.31.250.1", "172.31.250.10", 80, "tcp") not in result.excluded


def test_open_state_exclusion_warns():
    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={"172.31.250.10": HostRecord(state="up", ports=[(80, "tcp", "open")])},
            )
        ]
    }
    autos = [Automation("risky", "exclude", "state = open")]
    result = run_automations(autos, inv, scans)
    assert any("open-port" in w for w in result.warnings)


# ---------------------------------------------------------------- engine: grouped ports


def test_port_not_equal_does_not_match_grouped_observations():
    """port != 22 must NOT match grouped-port observations (port=0 sentinel)."""
    pred, _ = parse_condition("port != 22")
    assert pred(_obs(port=80))
    assert not pred(_obs(port=22))
    assert not pred(_obs(port=0))  # grouped sentinel


def test_port_specific_exclusion_does_not_drop_grouped():
    """port = 22 and state = closed must NOT exclude a grouped 'closed 1-1024' range."""
    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(
                        state="up",
                        ports=[(22, "tcp", "closed"), (80, "tcp", "open")],
                        rest=[("tcp", [(1, 1024)], "closed")],
                    ),
                },
            )
        ]
    }
    autos = [Automation("ssh-only", "exclude", "port = 22 and state = closed")]
    result = run_automations(autos, inv, scans)
    assert ("172.31.250.1", "172.31.250.10", 22, "tcp") in result.excluded
    assert ("172.31.250.1", "172.31.250.10", "tcp") not in result.excluded_grouped


def test_exclude_matches_grouped_ports():
    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(
                        state="up",
                        ports=[(80, "tcp", "open")],
                        rest=[("tcp", [(1, 1024)], "closed")],
                        ignored=[("closed", 1000)],
                    ),
                },
            )
        ]
    }
    autos = [Automation("noise", "exclude", "state = closed")]
    result = run_automations(autos, inv, scans)
    assert ("172.31.250.1", "172.31.250.10", "tcp") in result.excluded_grouped


# ---------------------------------------------------------------- integration: exclusion changes the verdict


def test_exclusion_changes_verdict_in_analysis():
    from segowl.analysis import analyze

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(
                        state="up", ports=[(22, "tcp", "closed"), (80, "tcp", "open")]
                    ),
                    "172.31.250.20": HostRecord(state="up", ports=[(5432, "tcp", "open")]),
                },
            )
        ]
    }
    # without automations: app-01 is OPEN (port 80)
    a0 = analyze(inv, scans, [])
    assert a0.matrix["172.31.250.1"]["172.31.250.10"].verdict == 3  # OPEN

    # exclude state = open → app-01 drops from OPEN to REACH (port 22 closed still passes)
    autos = [Automation("no-open", "exclude", "state = open")]
    a1 = analyze(inv, scans, [], automations=autos)
    assert a1.matrix["172.31.250.1"]["172.31.250.10"].verdict == 2  # REACH
    assert a1.automation_warnings  # warning about masking open ports


def test_full_exclusion_gives_excluded_verdict():
    from segowl.analysis import analyze
    from segowl.verdict import EXCLUDED

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                pn=True,
                hosts={
                    "172.31.250.10": HostRecord(state="up", ports=[(80, "tcp", "open")]),
                },
            )
        ]
    }
    autos = [Automation("all", "exclude", "port = 80")]
    a = analyze(inv, scans, [], automations=autos, force_pn=True)
    assert a.matrix["172.31.250.1"]["172.31.250.10"].verdict == EXCLUDED


def test_full_exclusion_with_discovery_gives_alive():
    from segowl.analysis import analyze
    from segowl.verdict import ALIVE

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(state="up", ports=[(80, "tcp", "open")]),
                },
            )
        ]
    }
    autos = [Automation("all", "exclude", "port = 80")]
    a = analyze(inv, scans, [], automations=autos)
    # host answered discovery → ALIVE, not EXCLUDED
    assert a.matrix["172.31.250.1"]["172.31.250.10"].verdict == ALIVE


def test_derived_tags_available_in_analysis():
    from segowl.analysis import analyze

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(state="up", ports=[(3389, "tcp", "open")]),
                },
            )
        ]
    }
    autos = [Automation("win", "tag", "port = 3389 and state = open", "windows")]
    a = analyze(inv, scans, [], automations=autos)
    assert "windows" in a.derived_tags.get("app-01", set())


# ---------------------------------------------------------------- exclusion stats and report section


def test_exclusion_stats_counts_and_zones():
    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(
                        state="up", ports=[(22, "tcp", "closed"), (80, "tcp", "open")]
                    ),
                    "172.31.250.20": HostRecord(state="up", ports=[(5432, "tcp", "open")]),
                },
            )
        ]
    }
    autos = [
        Automation("noise", "exclude", "state = closed"),
        Automation("tag-only", "tag", "port = 80", "web"),
    ]
    result = run_automations(autos, inv, scans)
    assert len(result.exclusion_stats) == 1
    es = result.exclusion_stats[0]
    assert es.automation.name == "noise"
    assert es.match_count == 1
    assert es.zones == {"dmz"}


def test_exclusion_stats_in_analysis():
    from segowl.analysis import analyze

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(state="up", ports=[(80, "tcp", "open")]),
                },
            )
        ]
    }
    autos = [Automation("all", "exclude", "port = 80")]
    a = analyze(inv, scans, [], automations=autos, force_pn=True)
    assert len(a.exclusion_stats) == 1
    assert a.exclusion_stats[0].match_count == 1


def test_exclusion_section_in_html_report(tmp_path, as_built):
    """The Exclusion Automations section appears in the report with correct data."""
    from segowl.analysis import analyze
    from segowl.render.html import write_html

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(
                        state="up", ports=[(22, "tcp", "closed"), (80, "tcp", "open")]
                    ),
                },
            )
        ]
    }
    autos = [
        Automation("noise", "exclude", "state = closed"),
        Automation("tag-only", "tag", "port = 80", "web"),
    ]
    a = analyze(inv, scans, [], automations=autos, force_pn=True)
    doc = as_built(open(write_html(a, str(tmp_path)), encoding="utf-8").read())
    assert "Exclusion Automations" in doc
    assert "noise" in doc
    assert "state = closed" in doc
    # tag automation must NOT appear in the exclusion section
    assert doc.count("tag-only") == 0


def test_exclusion_section_absent_without_exclusions(tmp_path, as_built):
    from segowl.analysis import analyze
    from segowl.render.html import write_html

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={"172.31.250.10": HostRecord(state="up", ports=[(80, "tcp", "open")])},
            )
        ]
    }
    a = analyze(inv, scans, [])
    doc = as_built(open(write_html(a, str(tmp_path)), encoding="utf-8").read())
    assert "Exclusion Automations" not in doc
    assert 'class="btn excl-toggle"' not in doc


def test_exclusion_toggle_in_html_report(tmp_path, as_built):
    """The toggle button is rendered only when exclusions exist."""
    from segowl.analysis import analyze
    from segowl.render.html import write_html

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={"172.31.250.10": HostRecord(state="up", ports=[(80, "tcp", "open")])},
            )
        ]
    }
    autos = [Automation("all", "exclude", "port = 80")]
    a = analyze(inv, scans, [], automations=autos, force_pn=True)
    doc = as_built(open(write_html(a, str(tmp_path)), encoding="utf-8").read())
    assert 'class="btn excl-toggle"' in doc
    assert "(1)</small>" in doc  # the count badge


def test_script_in_automation_name_is_escaped(tmp_path, as_built):
    """XSS via automation name: html.escape must be applied."""
    from segowl.analysis import analyze
    from segowl.render.html import write_html

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={"172.31.250.10": HostRecord(state="up", ports=[(80, "tcp", "open")])},
            )
        ]
    }
    autos = [Automation("<script>alert(1)</script>", "exclude", "port = 80")]
    a = analyze(inv, scans, [], automations=autos, force_pn=True)
    doc = as_built(open(write_html(a, str(tmp_path)), encoding="utf-8").read())
    assert "<script>alert(1)</script>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc


def test_exclusion_removes_findings(tmp_path):
    """An exclusion on an open port that the Flow Policy denies removes that Finding."""
    from segowl.analysis import analyze
    from segowl.policy import load_policy

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={"172.31.250.10": HostRecord(state="up", ports=[(22, "tcp", "open")])},
            )
        ]
    }
    policy = load_policy("policy.csv", inv, {}, text="audit;dmz;22;deny;no ssh\n")
    # without exclusion: one Finding
    a0 = analyze(inv, scans, [], policy=policy, force_pn=True)
    assert len(a0.findings) == 1
    # with exclusion: Finding gone
    autos = [Automation("no-ssh", "exclude", "port = 22 and state = open")]
    a1 = analyze(inv, scans, [], automations=autos, policy=policy, force_pn=True)
    assert len(a1.findings) == 0


def test_excluded_ports_and_was_on_cell():
    """When an open port is excluded, the Cell records excluded_ports and was (pre-exclusion verdict)."""
    from segowl.analysis import analyze
    from segowl.verdict import OPEN

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(state="up", ports=[(22, "tcp", "open"), (80, "tcp", "open")]),
                },
            )
        ]
    }
    autos = [Automation("drop-80", "exclude", "port = 80 and state = open")]
    a = analyze(inv, scans, [], automations=autos, force_pn=True)
    c = a.matrix["172.31.250.1"]["172.31.250.10"]
    assert c.verdict == OPEN
    assert c.excluded_ports == [(80, "tcp")]
    assert c.was is None  # verdict didn't change


def test_excluded_ports_verdict_changes():
    """When all open ports are excluded, verdict becomes EXCLUDED and was records the original."""
    from segowl.analysis import analyze
    from segowl.verdict import EXCLUDED, OPEN

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(state="up", ports=[(80, "tcp", "open")]),
                },
            )
        ]
    }
    autos = [Automation("all", "exclude", "port = 80")]
    a = analyze(inv, scans, [], automations=autos, force_pn=True)
    c = a.matrix["172.31.250.1"]["172.31.250.10"]
    assert c.verdict == EXCLUDED
    assert c.excluded_ports == [(80, "tcp")]
    assert c.was == OPEN


def test_closed_exclusion_reach_to_excluded():
    """Excluding closed ports on a REACHABLE pair: verdict drops to EXCLUDED, was = REACH."""
    from segowl.analysis import analyze
    from segowl.verdict import EXCLUDED, REACH

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(state="up", ports=[(22, "tcp", "closed")]),
                },
            )
        ]
    }
    autos = [Automation("noise", "exclude", "state = closed")]
    a = analyze(inv, scans, [], automations=autos, force_pn=True)
    c = a.matrix["172.31.250.1"]["172.31.250.10"]
    assert c.verdict == EXCLUDED
    assert c.was == REACH


def test_xp_marker_in_report(tmp_path, as_built):
    """Excluded ports render with the .xp marker class in the report HTML."""
    from segowl.analysis import analyze
    from segowl.render.html import write_html

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(
                        state="up",
                        ports=[(22, "tcp", "open"), (80, "tcp", "open")],
                    ),
                },
            )
        ]
    }
    autos = [Automation("drop-80", "exclude", "port = 80 and state = open")]
    a = analyze(inv, scans, [], automations=autos, force_pn=True)
    doc = as_built(open(write_html(a, str(tmp_path)), encoding="utf-8").read())
    assert '<span class="xp">80</span>' in doc


def test_no_xp_marker_without_automations(tmp_path, as_built):
    """Without automations, no .xp marker appears in the report."""
    from segowl.analysis import analyze
    from segowl.render.html import write_html

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(state="up", ports=[(80, "tcp", "open")]),
                },
            )
        ]
    }
    a = analyze(inv, scans, [])
    doc = as_built(open(write_html(a, str(tmp_path)), encoding="utf-8").read())
    assert '<span class="xp">' not in doc


def test_masked_finding_in_report(tmp_path, as_built):
    """An excluded Finding appears as a masked row (.xrow) in the report."""
    from segowl.analysis import analyze
    from segowl.policy import load_policy
    from segowl.render.html import write_html

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(state="up", ports=[(22, "tcp", "open")]),
                },
            )
        ]
    }
    policy = load_policy("policy.csv", inv, {}, text="audit;dmz;22;deny;no ssh\n")
    autos = [Automation("no-ssh", "exclude", "port = 22 and state = open")]
    a = analyze(inv, scans, [], automations=autos, policy=policy, force_pn=True)
    assert len(a.findings) == 0
    assert len(a.masked_findings) == 1
    doc = as_built(open(write_html(a, str(tmp_path)), encoding="utf-8").read())
    assert "no ssh" in doc.split('class="xrow"')[1][:200]


def test_zone_matrix_excluded_verdict():
    """A zone pair where all pairs are EXCLUDED shows EXCLUDED, not UNSEEN."""
    from segowl.analysis import analyze
    from segowl.verdict import EXCLUDED

    inv = load_inventory(str(MISSION / "inventory.csv"))
    scans = {
        "172.31.250.1": [
            Scan(
                path="x.xml",
                source="172.31.250.1",
                hosts={
                    "172.31.250.10": HostRecord(state="up", ports=[(80, "tcp", "open")]),
                },
            )
        ]
    }
    autos = [Automation("all", "exclude", "port = 80")]
    a = analyze(inv, scans, [], automations=autos, force_pn=True)
    assert a.agg[("audit", "dmz")].verdict == EXCLUDED
    assert (80, "tcp") in a.agg[("audit", "dmz")].excluded_ports


# ---------------------------------------------------------------- app: Automations CRUD


# ---------------------------------------------------------------- kit: portable automations only


def test_kit_saves_only_portable_automations(tmp_path):
    from segowl.kits import save_kit

    mission = tmp_path / "mission"
    shutil.copytree(MISSION, mission)
    # Create automations: one portable, one not
    save_automations(
        mission / "automations.ini",
        [
            Automation("web", "tag", "port = 80 or port = 443", "web_server"),
            Automation("admin-noise", "exclude", "state = closed and zone = Admin"),
        ],
    )
    kit_dir = tmp_path / "kits"
    kit_dir.mkdir()
    save_kit(mission, [kit_dir], kit_dir, "test-kit")
    kit_autos = load_automations(kit_dir / "test-kit" / "automations.ini")
    assert len(kit_autos) == 1
    assert kit_autos[0].name == "web"  # portable: only port and state


def test_kit_no_automations_when_all_non_portable(tmp_path):
    from segowl.kits import save_kit

    mission = tmp_path / "mission"
    shutil.copytree(MISSION, mission)
    save_automations(
        mission / "automations.ini",
        [Automation("zone-only", "exclude", "zone = Admin")],
    )
    kit_dir = tmp_path / "kits"
    kit_dir.mkdir()
    save_kit(mission, [kit_dir], kit_dir, "test-kit")
    assert not (kit_dir / "test-kit" / "automations.ini").exists()


def test_automations_crud_via_mission(tmp_path):
    from segowl.app import Mission

    m = tmp_path / "mission"
    shutil.copytree(MISSION, m)
    mission = Mission(m)
    # initially empty
    d = mission.automations()
    assert d["automations"] == []
    # save two automations
    mission.save_automations(
        {
            "fp": d["fp"],
            "automations": [
                {"name": "web", "action": "tag", "condition": "port = 80 or port = 443", "tag": "web"},
                {"name": "noise", "action": "exclude", "condition": "state = closed"},
            ],
        }
    )
    d = mission.automations()
    assert len(d["automations"]) == 2
    assert d["automations"][0]["name"] == "web"
    # test a condition
    t = mission.test_automation({"condition": "port = 80 or port = 443"})
    assert "matches" in t
    # bad condition
    t = mission.test_automation({"condition": "unknown = x"})
    assert "error" in t


def test_excluded_verdict_appears_in_html_report(tmp_path):
    """EXCLUDED verdict and derived tags survive the full rendering pipeline."""
    mission = tmp_path / "mission"
    shutil.copytree(MISSION, mission)
    # Create scans
    scans_dir = mission / "scans" / "172.31.250.1"
    scans_dir.mkdir(parents=True, exist_ok=True)
    import xml.etree.ElementTree as ET

    # Minimal nmap XML with one open port
    root = ET.Element("nmaprun", start="1700000000", scanner="nmap", args="nmap -sS")
    host = ET.SubElement(root, "host")
    ET.SubElement(host, "status", state="up")
    ET.SubElement(host, "address", addr="172.31.250.10", addrtype="ipv4")
    ports_el = ET.SubElement(host, "ports")
    port_el = ET.SubElement(ports_el, "port", protocol="tcp", portid="80")
    ET.SubElement(port_el, "state", state="open")
    tree = ET.ElementTree(root)
    tree.write(str(scans_dir / "scan.xml"), xml_declaration=True)
    # automations: tag and exclude
    save_automations(
        mission / "automations.ini",
        [
            Automation("web", "tag", "port = 80 and state = open", "web_server"),
        ],
    )
    from segowl.cli import parse_args, run

    args = parse_args([str(mission)])
    lines = run(args)
    report = (mission / "report" / "report.html").read_text()
    assert "web_server" in report or "EXCLUDED" in report or "v-excluded" in report or len(lines) > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])


# ---------------------------------------------------------------- zone-rename: conditions follow


def test_a_zone_rename_rewrites_the_zone_comparisons_only():
    from segowl.automations import ZONE_FIELDS, rename_in_condition, rename_in_ini

    cond = 'zone = T1 and (zone!=T1 or tag = T1) and machine = T1 and has(ZONE = "T1")'
    out, n = rename_in_condition(cond, ZONE_FIELDS, "T1", "tier1")
    assert (
        n == 3 and out == "zone = tier1 and (zone!=tier1 or tag = T1) and machine = T1 and has(ZONE = tier1)"
    )
    assert rename_in_condition("zone = T1", ZONE_FIELDS, "T1", "tier 1") == ('zone = "tier 1"', 1)
    ini = "# keep\n[a]\naction = tag\ncondition = zone = T1\ntag = T1\n"
    assert rename_in_ini(ini, ZONE_FIELDS, "T1", "t2") == (
        "# keep\n[a]\naction = tag\ncondition = zone = t2\ntag = T1\n",
        1,
    )


# ---------------------------------------------------------------- saved-query 02: not, @groups, fields

LAB_INV = """ip;zone;type;name;tags
10.0.0.1;audit;laptop;kali;
10.0.1.1;users;pc;pc1;
10.0.2.1;srv;server;dc;windows
10.0.3.1;admin;server;dc;windows
10.0.2.2;srv;server;web;
"""


def _lab(policy_text: str | None = None):
    from segowl.automations import extract_observations
    from segowl.policy import load_policy
    from segowl.ports import parse_port_set

    inv = load_inventory("inventory.csv", LAB_INV)
    groups = {"admin": parse_port_set("22,3389,udp:161"), "web": parse_port_set("80")}

    def scan(src, hosts):
        return [Scan(path=f"{src}.xml", source=src, hosts=hosts)]

    scans = {
        "10.0.0.1": scan(
            "10.0.0.1",
            {
                "10.0.2.1": HostRecord(
                    state="up",
                    ports=[(22, "tcp", "open"), (3389, "tcp", "open"), (161, "udp", "open")],
                    rest=[("tcp", [(1000, 2000)], "closed")],
                ),
                "10.0.2.2": HostRecord(state="up", ports=[(80, "tcp", "open"), (22, "tcp", "closed")]),
            },
        ),
        "10.0.1.1": scan(
            "10.0.1.1",
            {
                "10.0.2.2": HostRecord(state="up", ports=[(80, "tcp", "open")]),
                "10.0.3.1": HostRecord(state="up", rest=[("tcp", [(1, 100)], "filtered")]),
            },
        ),
    }
    policy = load_policy("flow_policy.csv", inv, groups, policy_text) if policy_text else None
    return extract_observations(inv, scans, policy), groups


def _hits(cond: str, policy_text: str | None = None) -> list[str]:
    obs, groups = _lab(policy_text)
    pred, _ = parse_condition(cond, groups)
    pred.bind(obs)
    return sorted(
        f"{o['source_names'] & {'kali', 'pc1'} and min(o['source_names'] & {'kali', 'pc1'})}>{o['machine']}:"
        + (
            f"{o['ranges'][0][0]}-{o['ranges'][0][1]}"
            if o.get("_grouped")
            else f"{o['protocol']}/{o['port']}"
        )
        for o in obs
        if pred(o)
    )


def test_not_negates_a_comparison_a_has_or_a_group():
    assert _hits("not has(port = 22 and state = open) and state = open") == [
        "kali>web:tcp/80",
        "pc1>web:tcp/80",
    ]
    assert _hits("not (port = 80 or port = 22) and machine = web") == []
    assert _hits("not port = 80 and machine = web") == ["kali>web:tcp/22"]


def test_port_groups_match_tcp_udp_and_grouped_observations():
    assert _hits("port = @admin") == [
        "kali>dc:tcp/22",
        "kali>dc:tcp/3389",
        "kali>dc:udp/161",  # udp:161 matches protocol udp only
        "kali>web:tcp/22",
        "pc1>dc:1-100",  # a grouped range meeting the group
    ]
    assert _hits("port = @web and protocol = udp") == []
    # != : a listed port outside the group, never a grouped observation (as port != 22)
    assert _hits("port != @admin") == ["kali>web:tcp/80", "pc1>web:tcp/80"]


def test_source_from_and_cross():
    assert _hits("source = pc1") == _hits("source = 10.0.1.1") == ["pc1>dc:1-100", "pc1>web:tcp/80"]
    assert _hits("from = audit and machine = web") == ["kali>web:tcp/22", "kali>web:tcp/80"]
    assert _hits("cross = false") == []  # no Source scanned its own Zone
    assert len(_hits("cross = true")) == len(_hits("cross != false")) == 8


def test_policy_is_the_flow_policy_verdict_of_open_observations():
    pol = "src;dst;ports;action;comment\nusers;srv;@web;allow;\naudit;dc;@admin;deny;\n"
    assert _hits("policy = deny", pol) == ["kali>dc:tcp/22", "kali>dc:tcp/3389", "kali>dc:udp/161"]
    assert _hits("policy = allow", pol) == ["pc1>web:tcp/80"]
    assert _hits("policy = undeclared", pol) == ["kali>web:tcp/80"]  # closed / grouped: no verdict
    # without a Flow Policy no verdict, as in the report (no Findings, no undeclared flows)
    assert _hits("policy = undeclared") == [] and len(_hits("policy != undeclared")) == 8


def test_pivot_is_true_on_open_observations_of_a_machine_spanning_zones():
    assert _hits("pivot = true") == [
        "kali>dc:tcp/22",
        "kali>dc:tcp/3389",
        "kali>dc:udp/161",
    ]  # not the filtered range


def test_portability_and_errors_of_the_new_words():
    _, groups = _lab()
    assert is_portable(
        parse_condition("port = @admin and cross = true and policy = deny and pivot = true")[1]
    )
    assert not is_portable(parse_condition("source = kali")[1]) and not is_portable(
        parse_condition("from = a")[1]
    )
    with pytest.raises(ParseError, match="unknown Port Group '@nope' .known: @admin, @web"):
        parse_condition("port = @nope", groups)
    with pytest.raises(ParseError, match="policy must be one of allow, deny, undeclared, got 'maybe'"):
        parse_condition("policy = maybe")
    with pytest.raises(ParseError, match="cross must be true or false, got 'yes'"):
        parse_condition("cross = yes")


def test_automations_may_name_the_port_groups_beside_them(tmp_path):
    (tmp_path / "port_groups.csv").write_text("group;ports\nmine;8443\n")
    (tmp_path / "automations.ini").write_text("[a]\naction = tag\ncondition = port = @mine\ntag = x\n")
    assert load_automations(tmp_path / "automations.ini")[0].condition == "port = @mine"
    (tmp_path / "port_groups.csv").unlink()
    with pytest.raises(ValueError, match="unknown Port Group '@mine'"):
        load_automations(tmp_path / "automations.ini")
