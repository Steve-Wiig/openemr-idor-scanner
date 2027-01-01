"""Measure how much of the write surface the reach gate can see.

Per checkout: PHP files considered (SKIP dirs excluded), files passing the reach
gate, files also passing the parameter gate, and write statements matched by the
detector's own write pattern - split by whether their file passes reach. Dynamic
table writes are counted separately: the detector never emits those.

This is a regex census, not a parser. "In reach" is an UPPER BOUND on writes the
detector could analyse, not the analysed count: the parameter gate narrows it
further and only unguarded writes become leads. It is not a recall estimate - the
writes outside reach have no ground truth here.
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import scan as S                      # noqa: E402
import idor_gates as G                # noqa: E402
from idor_controllers import SKIP     # noqa: E402

WRITE = re.compile(r"\b(?:UPDATE|DELETE\s+FROM|INSERT\s+INTO|REPLACE\s+INTO)\s+`?(\w+)", re.I)
DYNAMIC = re.compile(r"\b(?:UPDATE|DELETE\s+FROM|INSERT\s+INTO|REPLACE\s+INTO)\s+\$", re.I)


def census(tree):
    files = reach = param = 0
    w_all = w_reach = w_out = dyn = 0
    for p in tree.rglob("*.php"):
        if set(p.relative_to(tree).parts[:-1]) & SKIP:
            continue
        try:
            t = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        files += 1
        ws = len(WRITE.findall(t))
        dyn += len(DYNAMIC.findall(t))
        w_all += ws
        if S.REACH_RX.search(t):
            reach += 1
            w_reach += ws
            if S.PARAM_RX.search(G.strip_comments(t)):
                param += 1
        else:
            w_out += ws
    return {"files": files, "reach_pass": reach, "param_pass": param,
            "writes_total": w_all, "writes_in_reach_files": w_reach,
            "writes_outside_reach": w_out, "dynamic_table_writes": dyn}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--revisions-dir", type=Path, required=True)
    ap.add_argument("--tags", nargs="+", required=True)
    ap.add_argument("--output", type=Path, default=None)
    a = ap.parse_args()
    out = {}
    for tag in a.tags:
        tree = a.revisions_dir / tag
        if not tree.exists():
            print("ERROR missing checkout: %s" % tree, file=sys.stderr)
            return 2
        out[tag] = census(tree)
        c = out[tag]
        share = 100.0 * c["writes_outside_reach"] / max(1, c["writes_total"])
        print("%-8s files=%d reach=%d param=%d | writes=%d in-reach=%d outside=%d (%.1f%%) dynamic=%d"
              % (tag, c["files"], c["reach_pass"], c["param_pass"], c["writes_total"],
                 c["writes_in_reach_files"], c["writes_outside_reach"], share,
                 c["dynamic_table_writes"]), flush=True)
    if a.output:
        a.output.parent.mkdir(parents=True, exist_ok=True)
        a.output.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        print("wrote %s" % a.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
