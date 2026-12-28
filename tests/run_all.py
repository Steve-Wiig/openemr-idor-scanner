"""Run every test in this repository.

CI invokes this instead of a hand-maintained list, so a newly added test file
cannot be silently omitted from the gate.
"""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    targets = sorted(HERE.glob("test_*.py"))
    adv = HERE / "adversarial" / "run.py"
    if adv.exists():
        targets.append(adv)
    failed = []
    for t in targets:
        rel = t.relative_to(HERE.parent).as_posix()
        r = subprocess.run([sys.executable, str(t)], capture_output=True, text=True)
        print(("PASS" if r.returncode == 0 else "FAIL") + "  " + rel +
              "  (exit " + str(r.returncode) + ")")
        if r.returncode != 0:
            failed.append(rel)
            sys.stdout.write(r.stdout[-2000:])
            if r.stderr.strip():
                sys.stdout.write(r.stderr[-1000:])
    print("")
    print(str(len(targets) - len(failed)) + " passed, " + str(len(failed)) +
          " failed out of " + str(len(targets)))
    if failed:
        print("FAILED: " + ", ".join(failed))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()