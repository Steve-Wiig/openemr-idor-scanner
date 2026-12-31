"""End-to-end exercise of research/validate_temporal.py on a synthetic corpus.

The real harness needs OpenEMR checkouts that CI does not have; this corpus is
tiny and synthetic so the harness itself is gated. Tag directory names are the
harness's hardcoded semantic roles, reused deliberately (see mini_corpus/README).
"""
import json, re, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
MC = HERE / "mini_corpus"
HARNESS = HERE.parent / "research" / "validate_temporal.py"
STRONG = "interface/forms/mini_strong/save.php"
LATER = "interface/forms/mini_later/save.php"
WEAK = "interface/forms/mini_weak/save.php"
TRIAGE = "interface/forms/mini_triage/save.php"


def run_mini():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        tags = t / "tags"
        shutil.copytree(MC / "tags", tags)
        if re.search(r"\bgit\b|rev-parse", HARNESS.read_text(encoding="utf-8")):
            for d in sorted(tags.iterdir()):
                for cmd in [["init", "-q"], ["add", "-A"],
                            ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"]]:
                    subprocess.run(["git", "-C", str(d)] + cmd, capture_output=True)
        out = t / "summary.json"
        r = subprocess.run([sys.executable, str(HARNESS),
                            "--advisories", str(MC / "advisories.json"),
                            "--schema", str(MC / "tables.txt"),
                            "--ownership", str(MC / "ownership.tsv"),
                            "--revisions-dir", str(tags),
                            "--summary-json", str(out), "--include-paths"],
                           capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stdout[-2000:]); print(r.stderr[-800:])
            return False
        s = json.loads(out.read_text(encoding="utf-8"))
        p = s.get("paths", {})
        return (s["counts"]["strong"] == 1
                and s["counts"]["additional_v8_4_1"] == 1
                and s["counts"]["weak"] == 1
                and s["leads"] == {"v8_2_0": 5, "v8_3_0": 4, "v8_4_1": 3, "v8_5_0": 3}
                and p.get("strong") == [STRONG]
                and p.get("additional_v8_4_1") == [LATER]
                and p.get("weak") == [WEAK]
                and TRIAGE in p.get("triage", []))


def test_temporal_mini():
    assert run_mini()


if __name__ == "__main__":
    ok = run_mini()
    print(("PASS" if ok else "FAIL") + "  temporal mini-corpus")
    sys.exit(0 if ok else 1)
