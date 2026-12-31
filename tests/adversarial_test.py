"""Pytest bridge for the adversarial fixture suite.

Named *_test.py so pytest's default discovery finds it while tests/run_all.py
(which globs test_*.py and appends adversarial/run.py explicitly) does not run
the suite twice.
"""
import subprocess
import sys
from pathlib import Path

RUN = Path(__file__).resolve().parent / "adversarial" / "run.py"


def test_adversarial_suite():
    r = subprocess.run([sys.executable, str(RUN)], capture_output=True, text=True)
    assert r.returncode == 0, (r.stdout + r.stderr)[-4000:]


if __name__ == "__main__":
    try:
        test_adversarial_suite()
    except AssertionError as e:
        print(str(e))
        sys.exit(1)
    print("PASS adversarial bridge")
