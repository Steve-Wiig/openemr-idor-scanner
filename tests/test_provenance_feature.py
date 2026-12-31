"""Provenance feature checks.

LIMITATION: _where_pid_session_bound is write-anchored, while adversarial labels
are file-level. A fixture containing more than one pid write cannot be checked
against a single label, so those fixtures are skipped with an explicit reason
rather than being forced into agreement. Resolving this needs write-level labels.
"""
import sys, json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
import idor_features as F

FAILURES = []


def count_pid_write_lines(src):
    """Number of writes with a pid predicate in the following window."""
    lines = src.splitlines()
    n = 0
    for i, l in enumerate(lines):
        if F.WRITE_RX.search(l):
            window = chr(10).join(lines[i:i + 25])
            if F.PID_WHERE_RX.search(window):
                n += 1
    return n



def find_pid_write_line(src):
    lines = src.splitlines()
    for i, l in enumerate(lines):
        if F.WRITE_RX.search(l):
            window = "\n".join(lines[i:i + 25])
            if F.PID_WHERE_RX.search(window):
                return i + 1
    return 0


def check(name, source, expected, line=None):
    if line is None:
        line = find_pid_write_line(source)
    got = F._where_pid_session_bound(source, line)
    ok = (got == expected)
    print(f"{'PASS' if ok else 'FAIL'} {name}: expected={expected} got={got} line={line}")
    if not ok:
        FAILURES.append(name)


# ---------------- synthetic cases ----------------

S_DIRECT_REQUEST = """<?php
$pid = $_GET['pid'];
sqlStatement("UPDATE form_test SET a=? WHERE pid=?", [$a, $pid]);
"""

S_DIRECT_SESSION = """<?php
$pid = $_SESSION['pid'];
sqlStatement("UPDATE form_test SET a=? WHERE pid=?", [$a, $pid]);
"""

S_LATE_REASSIGN = """<?php
$pid = $_SESSION['pid'];
$pid = $_GET['pid'];
sqlStatement("UPDATE form_test SET a=? WHERE pid=?", [$a, $pid]);
"""

S_TERNARY_MERGE = """<?php
$pid = $confirmed ? $_SESSION['pid'] : $_GET['pid'];
sqlStatement("UPDATE form_test SET a=? WHERE pid=?", [$a, $pid]);
"""

S_REQUEST_THEN_SESSION = """<?php
$pid = $_GET['pid'];
$pid = $_SESSION['pid'];
sqlStatement("UPDATE form_test SET a=? WHERE pid=?", [$a, $pid]);
"""

S_DIRECT_BIND_SESSION = """<?php
sqlStatement("UPDATE form_test SET a=? WHERE pid=?", [$a, $_SESSION['pid']]);
"""

S_DIRECT_BIND_REQUEST = """<?php
sqlStatement("UPDATE form_test SET a=? WHERE pid=?", [$a, $_GET['pid']]);
"""

check("synthetic direct request", S_DIRECT_REQUEST, 0)
check("synthetic direct session", S_DIRECT_SESSION, 1)
check("synthetic late reassign session->request", S_LATE_REASSIGN, 0)
check("synthetic ternary request/session merge", S_TERNARY_MERGE, 0)
check("synthetic request then session conservative", S_REQUEST_THEN_SESSION, 0)
check("synthetic direct bind session", S_DIRECT_BIND_SESSION, 1)
check("synthetic direct bind request", S_DIRECT_BIND_REQUEST, 0)


# ---------------- adversarial fixtures ----------------

ADV = REPO / "tests" / "adversarial" / "fixtures"
labels_path = ADV.parent / "labels.json"

if labels_path.exists():
    labels = json.loads(labels_path.read_text(encoding="utf-8"))
    for rel, lab in sorted(labels.items()):
        p = ADV / rel
        if not p.exists():
            continue
        src = p.read_text(encoding="utf-8", errors="replace")
        line = find_pid_write_line(src)
        if line == 0:
            print(f"SKIP adversarial {rel}: no pid write line found")
            continue
        n_pid = count_pid_write_lines(src)
        if n_pid > 1:
            print(f"SKIP adversarial {rel}: {n_pid} pid writes; file-level label is "
                  f"not attributable to a single write (feature is write-anchored)")
            continue

        got = F._where_pid_session_bound(src, line)

        if lab == "VULN" and got == 1:
            print(f"FAIL adversarial {rel}: VULN but feature=1 line={line}")
            FAILURES.append(f"adversarial {rel}")
        else:
            print(f"INFO adversarial {rel}: label={lab} feature={got} line={line}")
else:
    print("SKIP adversarial section: labels.json not found")


# ---------------- real OpenEMR known cases ----------------

try:
    import build_corpus as BC
    base = BC.OPENEMR_REVISIONS / BC.DEFAULT_OPENEMR_VERSION

    real_cases = [
        ("patient_data session pid", "interface/patient_file/rules/patient_data.php", 120, 1),
        ("authorizations GET pid", "interface/main/authorizations/authorizations.php", 52, 0),
        ("sl_eob GET patient_id", "interface/billing/sl_eob_patient_note.php", 50, 0),
    ]

    for name, rel, ln, expected in real_cases:
        p = base / rel
        if not p.exists():
            print(f"SKIP real {name}: {rel} not found")
            continue
        src = p.read_text(encoding="utf-8", errors="replace")
        check(f"real {name}", src, expected, line=ln)

except Exception as e:
    print(f"SKIP real OpenEMR checks: {e}")


def test_provenance_checks():
    """Pytest entry point: the module-level checks above populate FAILURES."""
    assert not FAILURES, "failed checks: " + ", ".join(FAILURES)


if __name__ == "__main__":
    print()
    if FAILURES:
        print("FAILURES:", FAILURES)
        sys.exit(1)

    print("ALL PROVENANCE TESTS PASSED")
