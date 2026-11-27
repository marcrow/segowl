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
    assert r.machines["web-adm"].names == {"web-adm": ""}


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
