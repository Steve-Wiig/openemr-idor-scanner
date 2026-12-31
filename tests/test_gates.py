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


if __name__ == "__main__":
    main()
