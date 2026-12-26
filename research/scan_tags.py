"""Reproduce the cross-version remediation matrix. Requires OpenEMR tag checkouts."""
import argparse, json, subprocess, sys
from pathlib import Path
SCAN = Path(__file__).resolve().parents[1] / "src" / "scan.py"
def main():
    ap = argparse.ArgumentParser(description="Run the frozen scanner across version tags.")
    ap.add_argument("--revisions-dir", type=Path, required=True, help="dir with tag subdirs (v7_0_4, v8_2_0, ...)")
    ap.add_argument("--tags", nargs="+", default=["v7_0_4","v8_2_0","v8_3_0","v8_4_1","v8_5_0"])
    ap.add_argument("--advisories", type=Path, required=True)
    ap.add_argument("--known-vulns", type=Path)
    a = ap.parse_args()
    rows = []
    for t in a.tags:
        target = a.revisions_dir / t
        if not target.exists():
            print(t, "MISSING", flush=True); continue
        out = Path("output") / ("leads_" + t + ".json")
        cmd = [sys.executable, str(SCAN), "--target", str(target), "--advisories", str(a.advisories), "--output", str(out)]
        if a.known_vulns: cmd += ["--known-vulns", str(a.known_vulns)]
        print("=== " + t + " ===", flush=True)
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print(t, "SCAN FAILED", r.stderr[:200], flush=True); continue
        d = json.loads(out.read_text(encoding="utf-8"))
        novel = sum(1 for l in d["leads"] if not l["known"])
        known = sum(1 for l in d["leads"] if l["known"])
        rows.append((t, len(d["leads"]), novel, known))
        print("%-8s leads=%d novel=%d known=%d" % (t, len(d["leads"]), novel, known), flush=True)
    print("\n| Tag | Leads | Novel | Known |")
    print("|---|---|---|---|")
    for t, l, n, k in rows:
        print("| %s | %d | %d | %d |" % (t, l, n, k))
if __name__ == "__main__":
    main()