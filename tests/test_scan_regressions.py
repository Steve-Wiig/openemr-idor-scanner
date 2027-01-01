"""Regression tests for scan-level correctness fixes.

Covers two defects that the single-file adversarial fixtures cannot express,
because both depend on the layout of the scan target rather than one file:

  1. SKIP was matched against the ABSOLUTE path parts, so a target living under
     any directory named vendor/tests/.git silently produced zero leads.
  2. resolve_include_guard() treated a guard DEFINITION inside an included file
     as proof of authorization, even when it was never invoked.

Run: python tests/test_scan_regressions.py   (exit 0 = pass, 1 = fail)
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN = ROOT / "src" / "scan.py"
_TMP = []

VULN = (
    "<?php\n"
    "require_once(\"../../globals.php\");\n"
    "$id = $_GET[\"pid\"];\n"
    "sqlStatement(\"UPDATE form_vitals SET weight = ? WHERE id = ?\", [1, $id]);\n"
)


def lead_count(target):
    out = Path(target) / "out.json"
    adv = Path(target) / "adv.json"
    adv.write_text("[]", encoding="utf-8")
    subprocess.run(
        [sys.executable, str(SCAN), "--target", str(target),
         "--advisories", str(adv), "--output", str(out)],
        capture_output=True, text=True,
    )
    if not out.exists():
        return -1
    return len(json.loads(out.read_text(encoding="utf-8")).get("leads", []))


def lead_records(target):
    """Lead objects for a tree, so a case can assert annotations, not just counts."""
    out = Path(target) / "out.json"
    adv = Path(target) / "adv.json"
    adv.write_text("[]", encoding="utf-8")
    subprocess.run(
        [sys.executable, str(SCAN), "--target", str(target),
         "--advisories", str(adv), "--output", str(out)],
        capture_output=True, text=True,
    )
    if not out.exists():
        return []
    return json.loads(out.read_text(encoding="utf-8")).get("leads", [])


def case_vendor_root():
    base = Path(tempfile.mkdtemp())
    _TMP.append(base)
    t = base / "vendor"
    t.mkdir()
    (t / "v.php").write_text(VULN, encoding="utf-8")
    return lead_count(t)


def case_include_guard_definition():
    t = Path(tempfile.mkdtemp())
    _TMP.append(t)
    (t / "endpoint.php").write_text(
        "<?php\n"
        "require_once(\"../../globals.php\");\n"
        "require_once(\"guardlib.php\");\n"
        "$id = $_GET[\"pid\"];\n"
        "sqlStatement(\"UPDATE form_vitals SET weight = ? WHERE id = ?\", [1, $id]);\n",
        encoding="utf-8")
    (t / "guardlib.php").write_text(
        "<?php\n"
        "function guard_helper($id) {\n"
        "    EncounterFormAccess::assertFormBelongsToSessionPatient($id);\n"
        "}\n",
        encoding="utf-8")
    return lead_count(t)


def case_read_error_reported():
    t = Path(tempfile.mkdtemp())
    _TMP.append(t)
    (t / "real.php").write_text(VULN, encoding="utf-8")
    (t / "trap.php").mkdir()  # directory matching *.php -> read_text raises
    out = Path(t) / "out.json"; adv = Path(t) / "adv.json"
    adv.write_text("[]", encoding="utf-8")
    subprocess.run([sys.executable, str(SCAN), "--target", str(t),
                    "--advisories", str(adv), "--output", str(out)],
                   capture_output=True, text=True)
    if not out.exists(): return 0
    res = json.loads(out.read_text(encoding="utf-8"))
    errs = {e["file"] for e in res.get("stats", {}).get("read_errors", [])}
    leads = {l["file"] for l in res.get("leads", [])}
    return 1 if ("trap.php" in errs and "real.php" in leads) else 0


def case_read_error_gate_exit_code():
    """--fail-on-read-errors exits 3; default stays 0; lead gates take precedence.

    Uses a DIRECTORY named trap.php so read_text raises on every platform. A
    chmod-based fixture would need a Windows skip and would not run here.
    """
    t = Path(tempfile.mkdtemp())
    _TMP.append(t)
    (t / "real.php").write_text(VULN, encoding="utf-8")
    (t / "trap.php").mkdir()
    adv = t / "adv.json"; adv.write_text("[]", encoding="utf-8")
    out = t / "out.json"

    def code(extra):
        return subprocess.run(
            [sys.executable, str(SCAN), "--target", str(t),
             "--advisories", str(adv), "--output", str(out)] + extra,
            capture_output=True, text=True).returncode

    default = code([])
    gated = code(["--fail-on-read-errors"])
    precedence = code(["--fail-on-leads", "--fail-on-read-errors"])
    print("      exits: default=%d read-gate=%d lead-gate=%d (want 0/3/1)"
          % (default, gated, precedence))
    return 1 if (default == 0 and gated == 3 and precedence == 1) else 0



def case_include_guard_string_brace_definition():
    """A '}' inside a string in an included file must not truncate body blanking.

    _func_spans counted braces string-blind, so the blanked span ended at the
    string brace and a guard DEFINITION below it stayed visible - suppressing a
    real lead (false negative). The guard here is never invoked.
    """
    t = Path(tempfile.mkdtemp())
    _TMP.append(t)
    (t / "endpoint.php").write_text(
        "<?php\n"
        "require_once(\"../../globals.php\");\n"
        "require_once(\"guardlib.php\");\n"
        "$id = $_GET[\"pid\"];\n"
        "sqlStatement(\"UPDATE form_vitals SET weight = ? WHERE id = ?\", [1, $id]);\n",
        encoding="utf-8")
    (t / "guardlib.php").write_text(
        "<?php\n"
        "function guard_helper($id) {\n"
        "    $tpl = \"}\";\n"
        "    EncounterFormAccess::assertFormBelongsToSessionPatient($id);\n"
        "}\n",
        encoding="utf-8")
    leads = lead_records(t)
    # A guard DEFINITION is blanked, so no guard is found and no annotation appears.
    return 1 if len(leads) >= 1 and not leads[0].get("include_guard_unresolved") else 0
def case_include_guard_string_brace_invoked():
    """An INVOKED include guard is detected, but no longer clears the write.

    Same purpose as before - proving string-aware blanking still distinguishes a
    real top-level guard from a definition behind a string brace - re-expressed
    under the fail-closed contract: the lead is kept and the guard recorded as
    unresolved context. The definition-only sibling must NOT carry that flag,
    which is what shows blanking still works.
    """
    t = Path(tempfile.mkdtemp())
    _TMP.append(t)
    (t / "endpoint.php").write_text(
        "<?php\n"
        "require_once(\"../../globals.php\");\n"
        "require_once(\"guardlib.php\");\n"
        "$id = $_GET[\"pid\"];\n"
        "sqlStatement(\"UPDATE form_vitals SET weight = ? WHERE id = ?\", [1, $id]);\n",
        encoding="utf-8")
    (t / "guardlib.php").write_text(
        "<?php\n"
        "function helper() {\n"
        "    $tpl = \"}\";\n"
        "}\n"
        "EncounterFormAccess::assertFormBelongsToSessionPatient($_GET[\"pid\"]);\n",
        encoding="utf-8")
    leads = lead_records(t)
    return 1 if len(leads) == 1 and leads[0].get("include_guard_unresolved") is True else 0


_DUP_ENTITY = (
    "<?php\n"
    "class ORDataObject\n{\n    public function persist() {}\n}\n"
    "class FormDupEntity extends ORDataObject\n{\n"
    "    public $id;\n    function __construct($id = null) { $this->id = $id; }\n}\n"
)
_DUP_GUARDED = _DUP_ENTITY + (
    "class C_FormDup\n{\n    public $form;\n    function save()\n    {\n"
    "        $this->form = new FormDupEntity($_GET['id']);\n"
    "        EncounterFormAccess::assertFormBelongsToSessionPatient($_GET['id']);\n"
    "        $this->form->persist();\n    }\n}\n"
)
_DUP_UNGUARDED = _DUP_ENTITY + (
    "class C_FormDup\n{\n    public $form;\n    function save()\n    {\n"
    "        $this->form = new FormDupEntity($_GET['id']);\n"
    "        $this->form->persist();\n    }\n}\n"
)
_DUP_ENDPOINT = (
    "<?php\n"
    "require_once(\"../../globals.php\");\n"
    "$c = new C_FormDup();\n$c->save();\n"
)


def case_duplicate_class_fail_closed():
    """A guarded namesake must not mask an unguarded same-name class.

    Two files define C_FormDup; one guards, one does not. Resolution must fail
    closed across definitions regardless of filesystem enumeration order. The
    method bodies construct an ORM entity, because the controller lane requires
    a factory call or ORM construction as well as a request key and a persist.
    """
    t = Path(tempfile.mkdtemp())
    _TMP.append(t)
    (t / "a.php").write_text(_DUP_GUARDED, encoding="utf-8")
    (t / "b.php").write_text(_DUP_UNGUARDED, encoding="utf-8")
    (t / "endpoint.php").write_text(_DUP_ENDPOINT, encoding="utf-8")
    return lead_count(t)


def case_duplicate_class_all_guarded_clears():
    """When every same-name definition is guarded, no lead is emitted.

    Same shape as the fail-closed case, so a pass here means guards cleared the
    lead rather than the lane never reaching the write.
    """
    t = Path(tempfile.mkdtemp())
    _TMP.append(t)
    (t / "a.php").write_text(_DUP_GUARDED, encoding="utf-8")
    (t / "b.php").write_text(_DUP_GUARDED, encoding="utf-8")
    (t / "endpoint.php").write_text(_DUP_ENDPOINT, encoding="utf-8")
    return 1 if lead_count(t) == 0 else 0



def _ig_tree(lib_body, order="before", in_file=False):
    """Handler plus an included library, for include-guard resolution cases."""
    t = Path(tempfile.mkdtemp())
    _TMP.append(t)
    write = 'sqlStatement("DELETE FROM form_vitals WHERE id = ?", [$id]);\n'
    guard = "EncounterFormAccess::assertFormBelongsToSessionPatient($id);\n"
    inc = 'require_once("lib.php");\n'
    head = '<?php\nrequire_once("../../globals.php");\n$id = $_GET["id"];\n'
    if in_file:
        (t / "h.php").write_text(head + guard + write, encoding="utf-8")
    else:
        (t / "lib.php").write_text("<?php\n" + lib_body, encoding="utf-8")
        (t / "h.php").write_text(head + (inc + write if order == "before" else write + inc),
                                 encoding="utf-8")
    return t


def case_include_guard_unrelated_id_still_flags():
    """An include-side guard on a DIFFERENT identifier must not clear the write.

    resolve_include_guard returns a file-level boolean: it never checks which
    identifier the guard validates. Suppressing on it hid a request-keyed,
    unscoped write (false negative). The lead is kept and the guard recorded as
    unresolved context.
    """
    t = _ig_tree("EncounterFormAccess::assertFormBelongsToSessionPatient($unrelated);\n")
    return lead_count(t)


def case_include_guard_after_write_still_flags():
    """An include placed AFTER the write cannot have protected it."""
    t = _ig_tree("EncounterFormAccess::assertFormBelongsToSessionPatient($id);\n",
                 order="after")
    return lead_count(t)


def case_include_guard_in_file_guard_still_clears():
    """A guard in the SAME file before the write must still clear the lead.

    Proves the fix removes unproven include-side clearance without disabling
    in-file ownership recognition.
    """
    t = _ig_tree("", in_file=True)
    return 1 if lead_count(t) == 0 else 0


def main():
    cases = [
        ("skip-relative-to-target-root", case_vendor_root),
        ("include-guard-definition-not-invocation", case_include_guard_definition),
        ("read-error-reported-not-cleared", case_read_error_reported),
        ("read-error-gate-exit-code", case_read_error_gate_exit_code),
        ("include-guard-string-brace-definition", case_include_guard_string_brace_definition),
        ("include-guard-string-brace-invoked", case_include_guard_string_brace_invoked),
        ("duplicate-class-fail-closed", case_duplicate_class_fail_closed),
        ("duplicate-class-all-guarded-clears", case_duplicate_class_all_guarded_clears),
        ("include-guard-unrelated-id-still-flags", case_include_guard_unrelated_id_still_flags),
        ("include-guard-after-write-still-flags", case_include_guard_after_write_still_flags),
        ("include-guard-in-file-guard-still-clears", case_include_guard_in_file_guard_still_clears),
    ]
    # A case defined but not registered here would silently never run.
    import re as _rx
    _src = Path(__file__).resolve().read_text(encoding="utf-8")
    _n = len(_rx.findall(r"(?m)^def case_", _src))
    if len(cases) != _n:
        print("FAIL  registry: %d registered, %d defined" % (len(cases), _n))
        sys.exit(1)
    failed = 0
    for name, fn in cases:
        n = fn()
        ok = n >= 1
        print(("PASS  " if ok else "FAIL  ") + name + ": count=" + str(n) + " (expected >= 1)")
        if not ok:
            failed += 1
    total = len(cases)
    print(str(total - failed) + " passed, " + str(failed) + " failed out of " + str(total))
    for _p in _TMP:
        shutil.rmtree(_p, ignore_errors=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()


def test_script_suite():
    """Pytest bridge: run this module's script-mode checks (single source of truth).

    The canonical runner is tests/run_all.py; this wrapper gives pytest discovery
    without duplicating the check logic.
    """
    import subprocess, sys
    from pathlib import Path
    r = subprocess.run([sys.executable, str(Path(__file__).resolve())],
                       capture_output=True, text=True)
    assert r.returncode == 0, (r.stdout + r.stderr)[-3000:]
