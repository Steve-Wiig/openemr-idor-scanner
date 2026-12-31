"""Smoke test on synthetic fixtures - no real OpenEMR vulnerability paths."""
import json, subprocess, sys, tempfile
from pathlib import Path
SCAN = Path(__file__).resolve().parents[1] / "src" / "scan.py"
VULN = """<?php
require_once("../../globals.php");
$id = $_GET["id"];
sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [$_GET["weight"], $id]);
"""
GUARDED = """<?php
require_once("../../globals.php");
$id = $_GET["id"];
EncounterFormAccess::assertFormBelongsToSessionPatient($id);
sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [$_GET["weight"], $id]);
"""
def main():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        (t / "vuln.php").write_text(VULN, encoding="utf-8")
        (t / "guarded.php").write_text(GUARDED, encoding="utf-8")
        adv = t / "adv.json"; adv.write_text("[]", encoding="utf-8")
        out = t / "leads.json"
        r = subprocess.run([sys.executable, str(SCAN), "--target", str(t),
                            "--advisories", str(adv), "--output", str(out)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            print("SCAN FAILED", r.stderr); sys.exit(1)
        d = json.loads(out.read_text(encoding="utf-8"))
        files = {l["file"] for l in d["leads"]}
        ok = ("vuln.php" in files) and ("guarded.php" not in files)
        print("vuln.php flagged:", "vuln.php" in files)
        print("guarded.php cleared:", "guarded.php" not in files)
        print("SMOKE", "PASS" if ok else "FAIL")
        sys.exit(0 if ok else 1)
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
