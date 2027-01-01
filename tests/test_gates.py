"""Direct unit tests for the gate functions.

The adversarial fixtures are end-to-end: a failure tells you a file's verdict
changed, not which function broke. These localise a regression to one function.
Run: python tests/test_gates.py   (exit 0 = pass)
"""
import sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import idor_gates as G
import scan as S

CASES = []


def case(fn):
    CASES.append(fn)
    return fn


@case
def param_rx_accepts_all_request_sources():
    rx = G.param_rx(["pid", "id"])
    return bool(rx.search("$_GET['pid']") and rx.search('$_POST["id"]')
                and rx.search("filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT)")
                and rx.search("$_COOKIE['pid']"))


@case
def param_rx_rejects_non_identifier_and_session():
    rx = G.param_rx(["pid", "id"])
    return not rx.search("$_GET['note']") and not rx.search("$_SESSION['pid']")


@case
def provenance_session_is_trusted():
    sess, taint, row, own, asess = G.resolve_provenance("$pid = $_SESSION['pid'];")
    return "pid" in sess and "pid" not in taint


@case
def provenance_request_overwrite_de_trusts():
    sess, taint, row, own, asess = G.resolve_provenance(
        "$pid = $_SESSION['pid'];\n$pid = $_COOKIE['pid'];")
    return "pid" in taint


@case
def split_args_heredoc_is_one_token():
    s = "<<<'SQL'\nINSERT INTO t SET a = ?, b = ?\nSQL\n, [$x, $y]"
    parts = G._split_args(s)
    return len(parts) == 2 and parts[1].strip() == "[$x, $y]"


@case
def split_args_respects_quoted_comma():
    return G._split_args("'a,b', $c") == ["'a,b'", "$c"]


@case
def balanced_ignores_delimiter_inside_string():
    t = 'f("a ) b", [1])'
    body, end = G._balanced(t, 1, "(", ")")
    return body == '("a ) b", [1])'


@case
def analyze_session_scoped_update_is_guarded():
    src = ('<?php require_once("../../globals.php");\n'
           '$pid = $_SESSION["pid"];\n'
           'sqlStatement("UPDATE form_vitals SET w = ? WHERE pid = ?", [$_GET["id"], $pid]);\n')
    a = G.analyze(src, S.PREFIXES)
    return not a["unguarded_writes"] and len(a["guarded_writes"]) == 1


@case
def analyze_request_keyed_update_is_unguarded():
    src = ('<?php require_once("../../globals.php");\n'
           '$pid = $_GET["pid"];\n'
           'sqlStatement("UPDATE form_vitals SET w = ? WHERE pid = ?", [1, $pid]);\n')
    return len(G.analyze(src, S.PREFIXES)["unguarded_writes"]) == 1


OWN_INSERT = ('<?php require_once("../../globals.php");\n'
              '$formid = $_GET["formid"];\n'
              '$pid = $_SESSION["pid"];\n'
              '$note = $_POST["note"];\n'
              '$query = "INSERT INTO form_clinic_note (history, plan) VALUES (?, ?)";\n'
              '$newid = sqlInsert($query, [$note, $note]);\n'
              'addForm($encounter, "Clinic Note", $newid, "clinic_note", $pid, $userauthorized);\n')


@case
def analyze_own_record_insert_is_cleared():
    return not G.analyze(OWN_INSERT, S.PREFIXES)["unguarded_writes"]


@case
def analyze_own_insert_plus_unscoped_update_still_flags():
    src = OWN_INSERT + ('$rid = $_POST["id"];\n'
                        'sqlStatement("UPDATE form_clinic_note SET plan = ? WHERE id = ?", [$note, $rid]);\n')
    u = G.analyze(src, S.PREFIXES)["unguarded_writes"]
    return len(u) == 1 and u[0][4].strip().startswith("id")


@case
def is_known_exact_and_multi_component_suffix():
    return bool(S.is_known("a/b/save.php", {"a/b/save.php"})
                and S.is_known("root/a/b/save.php", {"a/b/save.php"}))


@case
def is_known_rejects_bare_filename_pattern():
    return not S.is_known("a/b/save.php", {"save.php"})


def _with_revisions(fn):
    import build_corpus as BC
    old_rev, old_def = BC.OPENEMR_REVISIONS, BC.DEFAULT_OPENEMR_VERSION
    BC.SOURCE_FALLBACKS.clear()
    try:
        return fn(BC)
    finally:
        BC.OPENEMR_REVISIONS, BC.DEFAULT_OPENEMR_VERSION = old_rev, old_def
        BC.SOURCE_FALLBACKS.clear()


@case
def source_requested_version_no_fallback():
    def go(BC):
        with tempfile.TemporaryDirectory() as td:
            rev = Path(td); (rev / "v1").mkdir()
            (rev / "v1" / "f.php").write_text("wanted", encoding="utf-8")
            BC.OPENEMR_REVISIONS = rev; BC.DEFAULT_OPENEMR_VERSION = "v2"
            txt = BC._openemr_source("f.php", "v1")
            return txt == "wanted" and not BC.SOURCE_FALLBACKS
    return _with_revisions(go)


@case
def source_fallback_is_recorded():
    def go(BC):
        with tempfile.TemporaryDirectory() as td:
            rev = Path(td); (rev / "v2").mkdir()
            (rev / "v2" / "f.php").write_text("default", encoding="utf-8")
            BC.OPENEMR_REVISIONS = rev; BC.DEFAULT_OPENEMR_VERSION = "v2"
            txt = BC._openemr_source("f.php", "v9")
            fb = list(BC.SOURCE_FALLBACKS)
            return (txt == "default" and len(fb) == 1
                    and fb[0]["used"] == "v2" and fb[0]["requested"] == "v9")
    return _with_revisions(go)


@case
def source_unresolved_returns_none_not_empty():
    def go(BC):
        with tempfile.TemporaryDirectory() as td:
            BC.OPENEMR_REVISIONS = Path(td); BC.DEFAULT_OPENEMR_VERSION = "v2"
            return BC._openemr_source("missing.php", "v1") is None
    return _with_revisions(go)


def main():
    failed = 0
    for fn in CASES:
        try:
            ok = bool(fn())
        except Exception as e:
            ok = False
            print("       error: " + type(e).__name__ + ": " + str(e)[:120])
        print(("PASS  " if ok else "FAIL  ") + fn.__name__)
        if not ok:
            failed += 1
    print(str(len(CASES) - failed) + " passed, " + str(failed) + " failed out of " + str(len(CASES)))
    sys.exit(1 if failed else 0)



# --- pytest discovery: explicit wrappers over the @case functions above ---

def test_param_rx_accepts_all_request_sources():
    assert param_rx_accepts_all_request_sources()

def test_param_rx_rejects_non_identifier_and_session():
    assert param_rx_rejects_non_identifier_and_session()

def test_provenance_session_is_trusted():
    assert provenance_session_is_trusted()

def test_provenance_request_overwrite_de_trusts():
    assert provenance_request_overwrite_de_trusts()

def test_split_args_heredoc_is_one_token():
    assert split_args_heredoc_is_one_token()

def test_split_args_respects_quoted_comma():
    assert split_args_respects_quoted_comma()

def test_balanced_ignores_delimiter_inside_string():
    assert balanced_ignores_delimiter_inside_string()

def test_analyze_session_scoped_update_is_guarded():
    assert analyze_session_scoped_update_is_guarded()

def test_analyze_request_keyed_update_is_unguarded():
    assert analyze_request_keyed_update_is_unguarded()

def test_analyze_own_record_insert_is_cleared():
    assert analyze_own_record_insert_is_cleared()

def test_analyze_own_insert_plus_unscoped_update_still_flags():
    assert analyze_own_insert_plus_unscoped_update_still_flags()

def test_is_known_exact_and_multi_component_suffix():
    assert is_known_exact_and_multi_component_suffix()

def test_is_known_rejects_bare_filename_pattern():
    assert is_known_rejects_bare_filename_pattern()

def test_source_requested_version_no_fallback():
    assert source_requested_version_no_fallback()

def test_source_fallback_is_recorded():
    assert source_fallback_is_recorded()

def test_source_unresolved_returns_none_not_empty():
    assert source_unresolved_returns_none_not_empty()

@case
def write_objects_are_named_with_stable_ids():
    import lead_schema as LS
    w = LS.write_objects("a/b.php", [("form_vitals", 4, "inline-call", ["id"], "id = ?", "UPDATE")])[0]
    return (w["table"] == "form_vitals" and w["line"] == 4 and w["verb"] == "UPDATE"
            and w["bind_source"] == "inline-call" and w["bind_vars"] == ["id"]
            and w["where"] == "id = ?" and len(w["id"]) == 16)


@case
def statement_id_survives_line_drift():
    import lead_schema as LS
    a = LS.write_objects("a/b.php", [("form_vitals", 4, "inline-call", ["id"], "id = ?", "UPDATE")])
    b = LS.write_objects("a/b.php", [("form_vitals", 40, "inline-call", ["id"], "id=?", "UPDATE")])
    return a[0]["id"] == b[0]["id"]


@case
def statement_id_differs_on_key_and_table():
    import lead_schema as LS
    a = LS.write_objects("a/b.php", [("form_vitals", 4, "inline-call", ["id"], "id = ?", "UPDATE")])[0]["id"]
    b = LS.write_objects("a/b.php", [("form_vitals", 4, "inline-call", ["pid"], "pid = ?", "UPDATE")])[0]["id"]
    c = LS.write_objects("a/b.php", [("form_phq9", 4, "inline-call", ["id"], "id = ?", "UPDATE")])[0]["id"]
    return a != b and a != c


@case
def statement_id_occurrence_ordinal():
    import lead_schema as LS
    w = ("form_vitals", 4, "inline-call", ["id"], "id = ?", "UPDATE")
    a = LS.write_objects("a/b.php", [w, w])
    return a[0]["id"] != a[1]["id"]


@case
def scan_output_schema_2_named_objects():
    import json, subprocess, sys, tempfile
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        (t / "save.php").write_text(
            '<?php\nrequire_once("../../globals.php");\n$id = $_GET["pid"];\n'
            'sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [1, $id]);\n',
            encoding="utf-8")
        (t / "adv.json").write_text("[]", encoding="utf-8")
        out = t / "leads.json"
        r = subprocess.run([sys.executable, str(root / "src" / "scan.py"),
                            "--target", str(t), "--advisories", str(t / "adv.json"),
                            "--output", str(out)], capture_output=True, text=True)
        if r.returncode != 0:
            return False
        d = json.loads(out.read_text(encoding="utf-8"))
        w = d["leads"][0]["unguarded"][0]
        return (d["schema_version"] == "2.0" and isinstance(w, dict)
                and w["table"] == "form_vitals" and w["where"].strip() == "id = ?"
                and len(w["id"]) == 16 and "lead_id" in d["leads"][0])


def test_write_objects_are_named_with_stable_ids():
    assert write_objects_are_named_with_stable_ids()


def test_statement_id_survives_line_drift():
    assert statement_id_survives_line_drift()


def test_statement_id_differs_on_key_and_table():
    assert statement_id_differs_on_key_and_table()


def test_statement_id_occurrence_ordinal():
    assert statement_id_occurrence_ordinal()


def test_scan_output_schema_2_named_objects():
    assert scan_output_schema_2_named_objects()

@case
def case_registry_matches_source():
    """Script mode must execute every @case defined in this file.

    The __main__ guard used to sit above later additions, so run_all silently ran
    a subset while pytest (which imports the whole module) ran them all. This case
    is defined before the guard, so a future append below it fails here.
    """
    import re
    from pathlib import Path
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    return len(CASES) == len(re.findall(r"(?m)^@case\b", src))


def test_case_registry_matches_source():
    assert case_registry_matches_source()


def _res(line, extra=False):
    import lead_schema as LS
    w = [("form_vitals", line, "inline-call", ["id"], "id = ?", "UPDATE")]
    if extra:
        w.append(("form_vitals", line + 1, "inline-call", ["pid"], "pid = ?", "DELETE"))
    objs = LS.write_objects("a/save.php", w)
    return {"schema_version": "2.0",
            "leads": [{"file": "a/save.php", "known": False, "method": "regex",
                       "unguarded": objs, "lead_id": LS.lead_id("a/save.php", "regex", writes=objs)}]}


@case
def baseline_ignores_line_drift():
    import lead_schema as LS
    return LS.baseline_new_leads(_res(4), _res(400)) == []


@case
def baseline_flags_new_write_in_known_file():
    import lead_schema as LS
    new = LS.baseline_new_leads(_res(4), _res(4, extra=True))
    return len(new) == 1 and new[0]["file"] == "a/save.php"


@case
def baseline_rejects_schema_1():
    import lead_schema as LS
    try:
        LS.baseline_new_leads({"schema_version": "1.0", "leads": []}, _res(4))
    except ValueError:
        return True
    return False


@case
def sarif_is_warning_level_with_statement_fingerprints():
    import lead_schema as LS
    d = LS.sarif_report(_res(4))
    r = d["runs"][0]["results"][0]
    return (d["version"] == "2.1.0" and r["level"] == "warning"
            and r["partialFingerprints"]["statementId/v1"] == _res(4)["leads"][0]["unguarded"][0]["id"]
            and r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "a/save.php"
            and len(d["runs"][0]["tool"]["driver"]["rules"]) == 2)


def _tiny_target(t):
    (t / "save.php").write_text(
        '<?php\nrequire_once("../../globals.php");\n$id = $_GET["pid"];\n'
        'sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [1, $id]);\n', encoding="utf-8")
    (t / "adv.json").write_text("[]", encoding="utf-8")


def _scan_cli(t, extra):
    import subprocess, sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    return subprocess.run([sys.executable, str(root / "src" / "scan.py"), "--target", str(t),
                           "--advisories", str(t / "adv.json"), "--output", str(t / "leads.json")] + extra,
                          capture_output=True, text=True)


@case
def fail_on_leads_exits_one_default_exits_zero():
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as td:
        t = Path(td); _tiny_target(t)
        return _scan_cli(t, []).returncode == 0 and _scan_cli(t, ["--fail-on-leads"]).returncode == 1


@case
def baseline_gate_exits_one_only_on_new_leads():
    import json, shutil, tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as td:
        t = Path(td); _tiny_target(t)
        if _scan_cli(t, []).returncode != 0:
            return False
        shutil.copyfile(t / "leads.json", t / "base.json")
        same = _scan_cli(t, ["--baseline", str(t / "base.json")])
        (t / "empty.json").write_text(json.dumps({"schema_version": "2.0", "leads": []}), encoding="utf-8")
        new = _scan_cli(t, ["--baseline", str(t / "empty.json")])
        (t / "old.json").write_text(json.dumps({"schema_version": "1.0", "leads": []}), encoding="utf-8")
        bad = _scan_cli(t, ["--baseline", str(t / "old.json")])
        return same.returncode == 0 and new.returncode == 1 and bad.returncode == 2


def test_baseline_ignores_line_drift():
    assert baseline_ignores_line_drift()


def test_baseline_flags_new_write_in_known_file():
    assert baseline_flags_new_write_in_known_file()


def test_baseline_rejects_schema_1():
    assert baseline_rejects_schema_1()


def test_sarif_is_warning_level_with_statement_fingerprints():
    assert sarif_is_warning_level_with_statement_fingerprints()


def test_fail_on_leads_exits_one_default_exits_zero():
    assert fail_on_leads_exits_one_default_exits_zero()


def test_baseline_gate_exits_one_only_on_new_leads():
    assert baseline_gate_exits_one_only_on_new_leads()


@case
def concatenated_sql_marks_where_truncated():
    src = ('<?php\n$q = "UPDATE form_vitals SET weight = ?";\n$q .= " WHERE id = ?";\n'
           '$id = $_GET["id"];\nsqlStatement($q, [1, $id]);\n')
    u = G.analyze(src, S.PREFIXES)["unguarded_writes"]
    if len(u) != 1:
        return False
    import lead_schema as LS
    o = LS.write_objects("a/b.php", u)[0]
    return o["where"] == "" and o["where_truncated"] is True


@case
def plain_sql_is_not_marked_truncated():
    src = ('<?php\n$id = $_GET["id"];\n'
           'sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [1, $id]);\n')
    u = G.analyze(src, S.PREFIXES)["unguarded_writes"]
    if len(u) != 1:
        return False
    import lead_schema as LS
    o = LS.write_objects("a/b.php", u)[0]
    return o["where"].strip() == "id = ?" and o["where_truncated"] is False


@case
def where_truncated_does_not_change_statement_id():
    import lead_schema as LS
    a = LS.write_objects("a/b.php", [("form_vitals", 4, "inline-call", ["id"], "id = ?", "UPDATE", False)])[0]
    b = LS.write_objects("a/b.php", [("form_vitals", 4, "inline-call", ["id"], "id = ?", "UPDATE", True)])[0]
    return a["id"] == b["id"] and a["where_truncated"] != b["where_truncated"]


def test_concatenated_sql_marks_where_truncated():
    assert concatenated_sql_marks_where_truncated()


def test_plain_sql_is_not_marked_truncated():
    assert plain_sql_is_not_marked_truncated()


def test_where_truncated_does_not_change_statement_id():
    assert where_truncated_does_not_change_statement_id()


@case
def import_scan_is_silent():
    """Importing the scanner must not print or load config eagerly.

    Also checks the lazy module attributes still expose the FULL derived
    vocabulary: leaving them at the base list would silently narrow detection.
    """
    import subprocess, sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    r = subprocess.run([sys.executable, "-c",
                        "import sys; sys.path.insert(0, %r); import scan" % str(root / "src")],
                       capture_output=True, text=True)
    if r.returncode != 0 or r.stdout or r.stderr:
        return False
    cfg = S.load_config()
    return (list(S.PREFIXES) == list(cfg.prefixes)
            and S.PARAM_RX.pattern == cfg.param_rx.pattern
            and len(cfg.prefixes) > 5)


def test_import_scan_is_silent():
    assert import_scan_is_silent()


@case
def fixture_count_gate_fails_on_missing_doc():
    """A gated document missing from the tree must FAIL, not silently skip.

    check_fixture_count() used `continue` on a missing file, so deleting any
    gated doc removed its assertion while the gate still printed PASS.
    Controls run against the real function on a controlled temp tree.
    """
    import json, shutil, sys, tempfile
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "research"))
    import lead_fingerprint as LF
    lab = root / "tests" / "adversarial" / "labels.json"
    n = len(json.loads(lab.read_text(encoding="utf-8")))

    def probe(drop=None, readme_count=None):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            (t / "tests" / "adversarial").mkdir(parents=True)
            shutil.copyfile(lab, t / "tests" / "adversarial" / "labels.json")
            rt = (root / "README.md").read_text(encoding="utf-8")
            if readme_count is not None:
                import re as _re
                rt = _re.sub(r"\d+ labeled PHP fixtures",
                             "%d labeled PHP fixtures" % readme_count, rt, count=1)
            (t / "README.md").write_text(rt, encoding="utf-8")
            shutil.copyfile(root / "ROADMAP.md", t / "ROADMAP.md")
            if drop:
                (t / drop).unlink()
            old = LF.REPO
            LF.REPO = t
            try:
                return LF.check_fixture_count()
            finally:
                LF.REPO = old

    return (probe() == []
            and any("README" in b for b in probe(readme_count=n + 999))
            and any("README" in b for b in probe(drop="README.md"))
            and any("ROADMAP" in b for b in probe(drop="ROADMAP.md")))


def test_fixture_count_gate_fails_on_missing_doc():
    assert fixture_count_gate_fails_on_missing_doc()


@case
def pins_gate_fails_on_missing_config():
    """A missing shipped config must FAIL check_pins, not skip the hash check.

    Same silent-skip class as the fixture-count fix: absent input weakened the
    gate while it still printed PASS. Controls call the real function.
    """
    import hashlib, sys, tempfile
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "research"))
    import lead_fingerprint as LF
    cfg_bytes = (root / "config" / "advisory_signatures.json").read_bytes()
    digest = hashlib.sha256(cfg_bytes.replace(b"\r\n", b"\n")).hexdigest()

    def probe(drop=False, corrupt=False):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            (t / "config").mkdir()
            (t / "README.md").write_text("# t\n\nMeasured at scanner `abc1234`\n", encoding="utf-8")
            if not drop:
                (t / "config" / "advisory_signatures.json").write_bytes(
                    cfg_bytes + (b"\n" if corrupt else b""))
            base = {"scanner_commit": "abc1234", "config_sha256": digest}
            old = LF.REPO
            LF.REPO = t
            try:
                return LF.check_pins(base)
            finally:
                LF.REPO = old

    return (probe() == []
            and any("config_sha256" in b for b in probe(corrupt=True))
            and any("config_sha256" in b for b in probe(drop=True)))


def test_pins_gate_fails_on_missing_config():
    assert pins_gate_fails_on_missing_config()


@case
def index_read_failures_are_recorded():
    """Controller-index read failures must be accounted, not silently empty.

    Calls the real build_index on a tree with an unreadable PHP path and checks
    the failure is recorded for the scan-level read-error gate.
    """
    import sys, tempfile
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "src"))
    import idor_controllers as C
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        (t / "Trap.php").mkdir()
        C._CACHE.clear()
        C.build_index(t)
        errs = C.read_errors()
        return len(errs) == 1 and all(isinstance(v, str) for v in errs.values())


def test_index_read_failures_are_recorded():
    assert index_read_failures_are_recorded()


@case
def controller_lane_shares_the_shipped_vocabulary():
    """Both lanes must resolve the same shipped signature config.

    The controller lane kept its own __file__-relative path with no fallback, so a
    non-editable install left it on its base keys while scan resolved the full
    config - a silently narrower lane inside one process. Probed in a flat
    installed-like layout with no config beside the modules; the exact-stdout
    comparison also fails if either module prints at import.
    """
    import shutil, subprocess, sys, tempfile
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        flat = t / "site"
        flat.mkdir()
        for p in sorted((root / "src").glob("*.py")):
            shutil.copyfile(p, flat / p.name)
        probe = t / "probe.py"
        probe.write_text(
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import scan as S, idor_controllers as C\n"
            "cfg = S.load_config()\n"
            "ok = C.REQ_ID.search('$x = $_GET[\"sale_id\"];') is not None\n"
            "print('%s %s' % (ok, len(cfg.prefixes) > 5))\n",
            encoding="utf-8")
        r = subprocess.run([sys.executable, str(probe), str(flat)],
                           capture_output=True, text=True, cwd=str(root))
        return r.returncode == 0 and r.stdout.strip() == "True True"


def test_controller_lane_shares_the_shipped_vocabulary():
    assert controller_lane_shares_the_shipped_vocabulary()


@case
def scan_reports_coverage_denominators():
    """A scan must report what it checked and what it never analysed.

    Four controlled files: analysed, reach-only, unreachable, and a dynamic-table
    write the detector cannot name. Locks the gate counts, the write counts, and
    that seen = in_reach + outside_reach.
    """
    import io, sys, tempfile
    from contextlib import redirect_stdout
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "src"))
    import scan as S
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        (t / "a.php").write_text(
            '<?php\nrequire_once("../../globals.php");\n$id = $_GET["pid"];\n'
            'sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [1, $id]);\n',
            encoding="utf-8")
        (t / "b.php").write_text(
            '<?php\nrequire_once("../../globals.php");\n$n = $_POST["note"];\n'
            'sqlStatement("UPDATE form_vitals SET note = ? WHERE id = ?", [$n, 1]);\n',
            encoding="utf-8")
        (t / "c.php").write_text(
            '<?php\nsqlStatement("UPDATE form_vitals SET x = ? WHERE id = ?", [1, 2]);\n',
            encoding="utf-8")
        (t / "d.php").write_text(
            '<?php\nrequire_once("../../globals.php");\n$id = $_GET["pid"];\n'
            'sqlStatement("UPDATE $tbl SET x = ? WHERE id = ?", [1, $id]);\n',
            encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            st = S.scan(t, set())["stats"]
        g, wr = st["gates"], st["writes"]
        return (st["files_considered"] == 4
                and g["files_reach_pass"] == 3
                and g["files_param_pass"] == 2
                and wr["seen"] == 3
                and wr["in_reach_files"] == 2
                and wr["outside_reach"] == 1
                and wr["in_analyzed_files"] == 1
                and wr["dynamic_table"] == 1
                and wr["seen"] == wr["in_reach_files"] + wr["outside_reach"])


def test_scan_reports_coverage_denominators():
    assert scan_reports_coverage_denominators()


@case
def baseline_sees_a_sink_beyond_the_display_cap():
    """A new write must trip the baseline gate even past any preview limit.

    Six unguarded writes are baselined, then a seventh is added. The detector
    finds seven; if the lead serialises only six, the statement IDs and lead_id
    are unchanged and the gate reports nothing - a new sink passing CI.
    """
    import io, sys, tempfile
    from contextlib import redirect_stdout
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "src"))
    import scan as S
    from lead_schema import baseline_new_leads

    def tree(n):
        t = Path(tempfile.mkdtemp())
        body = "".join(
            'sqlStatement("UPDATE form_vitals SET a%d=1 WHERE id = ?",[$id]);\n' % i
            for i in range(n))
        (t / "h.php").write_text(
            '<?php\nrequire_once("../../globals.php");\n$id=$_GET["id"];\n' + body,
            encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            r = S.scan(t, set())
        r["schema_version"] = "2.0"
        return r

    base, after = tree(6), tree(7)
    if not base["leads"] or not after["leads"]:
        return False
    return (len(after["leads"][0]["unguarded"]) == 7
            and len(baseline_new_leads(base, after)) == 1)


def test_baseline_sees_a_sink_beyond_the_display_cap():
    assert baseline_sees_a_sink_beyond_the_display_cap()


if __name__ == "__main__":
    main()
