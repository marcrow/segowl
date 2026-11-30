import pytest

from segowl import machine_names as mn

NAMES = [
    "srv001",
    "srv001-adm",
    "srv001-bck",
    "SRV002.corp.local",
    "adm-srv002",
    "srv003-adm",
    "srv003-bck",
    "srv004",
    "srv004-adm-bck",
    "old-box-17",
    "web",
    "web-adm",
    "web-bck",
    "print01",
]


def res(lines: str, names=NAMES):
    rules, errors = mn.parse(mn.HEADER + lines)
    assert errors == []
    return mn.resolve(rules, names)


def test_suffix_prefix_case_domain_chain_and_absent_stem():
    r = res("suffix;-adm\nsuffix;-bck\nprefix;adm-\n")
    m = r.machine_of
    assert m["srv001-adm"] == m["srv001-bck"] == m["srv001"] == "srv001"
    assert m["SRV002.corp.local"] == m["adm-srv002"] == "srv002"  # prefix, case and DNS domain
    assert m["srv004-adm-bck"] == "srv004"  # stripped repeatedly
    assert m["srv003-adm"] == m["srv003-bck"] == "srv003"  # no Interface bears srv003
    assert r.machines["srv001"].names == {
        "srv001": "",
        "srv001-adm": "suffix -adm",
        "srv001-bck": "suffix -bck",
    }
    assert m["print01"] == "print01" and "print01" not in [x.name for x in r.joined]


def test_lone_affixed_name_takes_its_stem():
    r = res("suffix;-adm\n", ["srv005-adm", "print01"])
    assert r.machine_of["srv005-adm"] == "srv005" and [x.name for x in r.joined] == ["srv005"]


def test_never_reduced_to_empty():
    r = res("suffix;-adm\nprefix;-adm\n", ["-adm", "-adm-adm"])
    assert r.machine_of["-adm"] == "-adm" and r.machine_of["-adm-adm"] == "-adm"


def test_manual_join_is_transitive_and_named_after_the_first_name():
    r = res(
        "same-machine;fileserver;nas-backup\nsame-machine;nas-backup;print01\n",
        ["print01", "nas-backup", "fileserver"],
    )
    assert set(r.machine_of.values()) == {"fileserver"}
    assert r.machines["fileserver"].names["print01"] == "same-machine, line 8"


def test_manual_join_onto_an_affix_stem():
    r = res("suffix;-adm\nsuffix;-bck\nsame-machine;srv001;old-box-17\nsame-machine;srv003;print01\n")
    assert r.machine_of["old-box-17"] == r.machine_of["srv001-adm"] == "srv001"
    assert r.machine_of["print01"] == "srv003"


def test_different_machines_beats_the_affix_of_that_pair_only():
    r = res("suffix;-adm\nsuffix;-bck\ndifferent-machines;web;web-adm\n")
    assert r.machine_of["web-adm"] == "web-adm"
    assert r.machine_of["web-bck"] == "web"
    assert r.machines["web-adm"].names == {"web-adm": "kept apart, line 9"}  # its own Machine, and why


def test_contradiction_names_the_lines():
    rules, _ = mn.parse(mn.HEADER + "same-machine;web;web-adm\ndifferent-machines;web;web-adm\n")
    assert mn.resolve(rules, NAMES).errors == [
        "line 8: different-machines web;web-adm contradicts same-machine line 7"
    ]


def test_parse_errors_carry_the_line():
    _, errors = mn.parse("kind;name;other\nsufix;-adm\nsuffix\nsame-machine;web\n# note\n")
    assert errors == [
        "line 2: unknown kind 'sufix' (expected suffix, prefix, same-machine, different-machines)",
        "line 3: suffix without a value",
        "line 4: same-machine needs two names",
    ]


def test_no_file_changes_nothing(tmp_path):
    r = mn.load(tmp_path / mn.FILE, NAMES)
    assert r.machine_of == {n: n for n in NAMES} and r.joined == []


def test_load_exits_on_an_invalid_file(tmp_path):
    (tmp_path / mn.FILE).write_text("same-machine;a;b\ndifferent-machines;a;b\n")
    with pytest.raises(SystemExit, match="line 2"):
        mn.load(tmp_path / mn.FILE, ["a", "b"])


def test_writer_keeps_comments_and_starts_with_the_header():
    t = mn.add_line("", "suffix;-adm")
    assert t == mn.HEADER + "suffix;-adm\n"
    t = mn.add_line("# mine\nsuffix;-adm\nfoo;bar\n", "suffix;-bck")
    assert t == "# mine\nsuffix;-adm\nfoo;bar\nsuffix;-bck\n"
    assert mn.remove_lines(t, [2]) == "# mine\nfoo;bar\nsuffix;-bck\n"


def test_prefix_and_suffix_on_one_name():
    r = res("suffix;-bck\nprefix;adm-\n", ["adm-srv006-bck", "srv006"])
    assert r.machine_of["adm-srv006-bck"] == "srv006"
    assert r.machines["srv006"].names["adm-srv006-bck"] == "suffix -bck + prefix adm-"


# ---------------------------------------------------------------- effects on the analysis (ticket 03)
def _joined_mission(tmp_path):
    from segowl.inventory import load_inventory

    (tmp_path / "inventory.csv").write_text(
        "ip;zone;type;name;tags\n10.0.0.1;A;vm;srv001;linux\n10.0.1.1;B;vm;srv001-adm;admin\n"
        "10.0.0.9;A;ws;srv009;\n10.0.1.9;B;ws;srv009-adm;\n"
    )
    (tmp_path / mn.FILE).write_text("suffix;-adm\n")
    return load_inventory(str(tmp_path / "inventory.csv"))


def test_joined_names_are_one_machine_for_pivots_self_tags_policy_and_automations(tmp_path):
    from segowl.analysis import analyze
    from segowl.automations import extract_observations, parse_condition
    from segowl.nmap import parse_scan
    from segowl.policy import load_policy

    inv = _joined_mission(tmp_path)
    assert inv["10.0.1.1"].machine == "srv001" and inv["10.0.1.1"].name == "srv001-adm"  # real name kept
    assert inv["10.0.0.1"].extra["tags"] == inv["10.0.1.1"].extra["tags"] == "linux,admin"
    scan = tmp_path / "10.0.0.9.gnmap"
    scan.write_text(
        "Host: 10.0.0.1 ()\tPorts: 22/open/tcp//ssh///\nHost: 10.0.1.9 ()\tPorts: 22/open/tcp//ssh///\n"
    )
    scans = {"10.0.0.9": [parse_scan(str(scan), "10.0.0.9")]}
    a = analyze(inv, scans, [])
    assert a.pivots == {"srv001": [("10.0.0.9", "10.0.0.1", [(22, "tcp")])]}
    assert "10.0.1.9" not in a.matrix["10.0.0.9"]  # srv009-adm is the Source's own Machine: Self
    (tmp_path / "pol.csv").write_text("src;dst;ports;action\n*;srv001-adm;22;deny\n")
    rule = load_policy(str(tmp_path / "pol.csv"), inv, {})[0]
    assert rule.matches(inv["10.0.0.9"], inv["10.0.0.1"], (22, "tcp"))  # names srv001-adm, hits srv001
    obs = extract_observations(inv, scans)
    for name in ("srv001", "srv001-adm"):
        assert [o["target"] for o in obs if parse_condition(f"machine = {name}")[0](o)] == ["10.0.0.1"]


def test_without_the_file_nothing_is_joined(tmp_path):
    inv = _joined_mission(tmp_path)
    (tmp_path / mn.FILE).unlink()
    from segowl.inventory import load_inventory

    inv = load_inventory(str(tmp_path / "inventory.csv"))
    assert inv["10.0.1.1"].machine == "srv001-adm" and inv["10.0.0.1"].extra["tags"] == "linux"


def test_a_source_scripts_skip_every_interface_of_its_joined_machine(tmp_path):
    from segowl.app import Mission

    _joined_mission(tmp_path)
    targets = Mission(tmp_path).targets("10.0.0.9")
    assert "10.0.1.9" not in targets and "10.0.1.1" in targets
    assert Mission(tmp_path).targets("10.0.0.9", tags=["admin"]) == ["10.0.0.1", "10.0.1.1"]  # tags add up


# ---------------------------------------------------------------- the report (ticket 04)
def test_report_shows_each_joined_machine_real_names_and_why(tmp_path, as_built):
    from segowl.analysis import analyze
    from segowl.nmap import parse_scan
    from segowl.render.html import write_html

    inv = _joined_mission(tmp_path)
    scan = tmp_path / "10.0.0.9.gnmap"
    scan.write_text("Host: 10.0.0.1 ()\tPorts: 22/open/tcp//ssh///\n")
    a = analyze(inv, {"10.0.0.9": [parse_scan(str(scan), "10.0.0.9")]}, [])
    doc = as_built(open(write_html(a, str(tmp_path)), encoding="utf-8").read())
    assert "2 Machine(s) joined by machine_names.csv" in doc  # header
    assert "<th>srv001</th><td>srv001 · srv001-adm (suffix -adm)</td>" in doc  # the list, Pivot tab
    assert '<small class="muted">srv001 · srv001-adm (suffix -adm)</small>' in doc  # Pivot card
    assert "srv001 (srv001-adm) · 10.0.0.1, 10.0.1.1" in doc  # Per target picker: real names searchable
    assert "Joined Machine: srv001 · srv001-adm (suffix -adm)" in doc
    assert '"why": "suffix -adm"' in doc or '"why":"suffix -adm"' in doc  # diagram tooltip


def test_an_untouched_fqdn_or_upper_case_name_carries_no_join_reason():
    r = mn.resolve(mn.Rules(suffixes=["-adm"]), ["DC01", "fs.corp.local"])
    assert r.machines["DC01"].names == {"DC01": ""}
    assert r.machines["fs.corp.local"].names == {"fs.corp.local": ""}


# ---------------------------------------------------------------- Join and Separate (tickets 05, 06)
GEST = ["srv001", "srv001-adm", "srv001-bck", "old-box-17", "legacy", "web", "web-adm", "srv003-adm"]


def _m(text):
    return mn.resolve(mn.parse(text)[0], GEST).machine_of


def test_separate_an_affix_join_writes_different_machines_and_join_undoes_it():
    text = mn.HEADER + "suffix;-adm\n"
    sep, log, also = mn.separate(text, GEST, "srv001-adm")
    assert log == ["+ different-machines;srv001;srv001-adm"] and also == []
    assert _m(sep)["srv001-adm"] == "srv001-adm" and _m(sep)["srv003-adm"] == "srv003"
    assert mn.resolve(mn.parse(sep)[0], GEST).machines["srv001-adm"].names == {
        "srv001-adm": "kept apart, line 8"
    }
    back, log = mn.join(sep, GEST, "srv001-adm", "srv001")
    assert back == text and log == ["− different-machines;srv001;srv001-adm"]


def test_join_writes_same_machine_and_separate_removes_it():
    text = mn.HEADER + "suffix;-adm\n"
    joined, log = mn.join(text, GEST, "old-box-17", "srv001")
    assert log == ["+ same-machine;srv001;old-box-17"] and _m(joined)["old-box-17"] == "srv001"
    names = mn.resolve(mn.parse(joined)[0], GEST).machines["srv001"].names
    assert names["srv001"] == "" and names["old-box-17"] == "same-machine, line 8"  # srv001 bears the name
    back, log, also = mn.separate(joined, GEST, "old-box-17")
    assert back == text and log == ["− same-machine;srv001;old-box-17"] and also == []


def test_separating_the_middle_of_a_chain_names_the_others():
    text = "same-machine;srv001;old-box-17\nsame-machine;old-box-17;legacy\n"
    _, log, also = mn.separate(text, GEST, "old-box-17")
    assert len(log) == 2 and also == ["legacy"]


def test_a_gesture_never_writes_a_file_that_fails_to_load():
    with pytest.raises(ValueError, match="would not load"):
        mn.join("oops;x\n", GEST, "web", "srv001")
    with pytest.raises(ValueError, match="already"):
        mn.join("suffix;-adm\n", GEST, "web-adm", "web")


# ---------------------------------------------------------------- the app (tickets 05, 06)
def test_app_previews_a_draft_saves_it_and_refuses_one_that_does_not_load(tmp_path):
    from segowl.app import Conflict, Mission

    _joined_mission(tmp_path)
    (tmp_path / mn.FILE).unlink()
    m = Mission(tmp_path)
    d = m.machine_names()
    assert d["text"] == "" and d["preview"]["machines"] == [] and d["fp"] == ""
    d = m.machine_names(d["text"], {"add": "suffix;-adm"})  # a new file starts with the help header
    assert d["text"].startswith(mn.HEADER) and d["preview"]["rules"]["suffix"][0]["hits"] == 2
    assert [x["name"] for x in d["preview"]["machines"]] == ["srv001", "srv009"]
    assert not (tmp_path / mn.FILE).exists()  # a draft writes nothing
    assert m.machine_names("same-machine;srv001;srv0009\n")["preview"]["warnings"] == [
        "line 1: srv0009 is in no inventory name"
    ]
    with pytest.raises(ValueError, match="No line 99"):
        m.machine_names(d["text"], {"remove": 99})
    saved = m.save_machine_names(d["text"], "")
    assert (tmp_path / mn.FILE).read_text() == d["text"]
    with pytest.raises(Conflict):
        m.save_machine_names(d["text"], "")  # stale fingerprint
    with pytest.raises(ValueError, match="Not saved"):
        m.save_machine_names(
            d["text"] + "different-machines;srv001;srv001-adm\nsame-machine;srv001;srv001-adm\n", saved["fp"]
        )
    g = m.save_machine_names("", saved["fp"], {"separate": "srv001-adm"})  # a gesture: on disk, at once
    assert g["log"] == ["+ different-machines;srv001;srv001-adm"]
    assert g["preview"]["machine_of"]["10.0.1.1"] == "srv001-adm"
    assert (tmp_path / "inventory.csv").read_text().count(
        "srv001-adm"
    ) == 1  # the inventory is never rewritten
