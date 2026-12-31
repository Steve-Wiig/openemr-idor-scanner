"""Fetch fail-closed tests: partial/empty corpora must not be written silently.

Stubs requests.get (no network) and drives fetch_advisories.main() directly.
Run: python tests/test_fetch_advisories.py   (exit 0 = pass)
"""
import io, json, sys, tempfile
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import fetch_advisories as F


class Resp:
    def __init__(self, items, next_url=None):
        self.status_code = 200
        self._items = items
        self.headers = {"Link": '<%s>; rel="next"' % next_url} if next_url else {}

    def json(self):
        return self._items


def run_main(responses, extra, tmp):
    out = tmp / "adv.json"
    old_argv, old_get = sys.argv, F.requests.get
    seq = iter(responses)
    F.requests.get = lambda *a, **k: next(seq)
    sys.argv = ["fetch_advisories.py", "--output", str(out)] + extra
    so, se = io.StringIO(), io.StringIO()
    code = 0
    try:
        with redirect_stdout(so), redirect_stderr(se):
            F.main()
    except SystemExit as e:
        code = int(e.code or 0)
    finally:
        sys.argv, F.requests.get = old_argv, old_get
    return code, out, se.getvalue()


def case_complete():
    with tempfile.TemporaryDirectory() as td:
        code, out, _ = run_main([Resp([{"ghsa_id": "A"}], "https://x/p2"),
                                 Resp([{"ghsa_id": "B"}])], [], Path(td))
        return (code == 0 and out.exists()
                and len(json.loads(out.read_text())) == 2
                and not Path(str(out) + ".meta.json").exists())


def case_partial_fails():
    with tempfile.TemporaryDirectory() as td:
        code, out, err = run_main([Resp([{"ghsa_id": "A"}], "https://x/p2")],
                                  ["--max-pages", "1"], Path(td))
        return code == 3 and not out.exists() and "PARTIAL" in err


def case_partial_allowed():
    with tempfile.TemporaryDirectory() as td:
        code, out, _ = run_main([Resp([{"ghsa_id": "A"}], "https://x/p2")],
                                ["--max-pages", "1", "--allow-partial"], Path(td))
        if code != 0 or not out.exists():
            return False
        meta = json.loads(Path(str(out) + ".meta.json").read_text())
        return meta.get("partial") is True


def case_empty_fails():
    with tempfile.TemporaryDirectory() as td:
        code, out, _ = run_main([Resp([])], [], Path(td))
        return code == 3 and not out.exists()


def main():
    cases = [("complete-fetch-writes-no-sidecar", case_complete),
             ("partial-corpus-fails-closed", case_partial_fails),
             ("partial-allowed-writes-sidecar", case_partial_allowed),
             ("empty-corpus-fails-closed", case_empty_fails)]
    failed = 0
    for name, fn in cases:
        ok = fn()
        print(("PASS  " if ok else "FAIL  ") + name)
        if not ok:
            failed += 1
    print(str(len(cases) - failed) + " passed, " + str(failed) + " failed out of " + str(len(cases)))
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
