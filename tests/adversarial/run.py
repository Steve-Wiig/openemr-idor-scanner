import json, subprocess, sys, tempfile, shutil
from pathlib import Path

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
LABELS_FILE = Path(__file__).resolve().parent / "labels.json"
SCAN = Path(__file__).resolve().parents[2] / "src" / "scan.py"


def main():
    labels = json.loads(LABELS_FILE.read_text(encoding="utf-8"))

    php_files = sorted(FIXTURES_DIR.rglob("*.php"))

    if not php_files:
        print("No PHP fixtures found.")
        sys.exit(1)

    passed = 0
    failed = 0
    skipped = 0

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        adv_file = td / "advisories.json"
        adv_file.write_text("[]", encoding="utf-8")

        for fixture in php_files:
            rel = str(fixture.relative_to(FIXTURES_DIR)).replace("\\", "/")
            expected = labels.get(rel)
            if expected is None:
                print(f"SKIP  {rel} (no label)")
                skipped += 1
                continue

            # Isolate each fixture in its own temp dir
            iso = td / "iso"
            if iso.exists():
                shutil.rmtree(iso)
            iso.mkdir()
            shutil.copy2(fixture, iso / fixture.name)

            out_file = iso / "out.json"

            r = subprocess.run(
                [sys.executable, str(SCAN), "--target", str(iso),
                 "--advisories", str(adv_file), "--output", str(out_file)],
                capture_output=True, text=True,
            )

            if r.returncode != 0:
                print(f"ERROR {rel}: scanner exited {r.returncode}")
                print(r.stderr)
                failed += 1
                continue

            result = json.loads(out_file.read_text(encoding="utf-8"))
            flagged = any(l["file"] == fixture.name for l in result.get("leads", []))
            actual = "VULN" if flagged else "SAFE"

            status = "PASS" if actual == expected else "FAIL"
            if status == "PASS":
                passed += 1
            else:
                failed += 1
            print(f"{status}  {rel}: expected={expected}, actual={actual}")

    total = passed + failed
    print(f"\n{passed} passed, {failed} failed out of {total} (skipped {skipped})")
    if skipped:
        print(f"ERROR: {skipped} fixture(s) have no label; treated as failure")
    sys.exit(1 if (failed > 0 or skipped > 0) else 0)


if __name__ == "__main__":
    main()
