"""Broaden the temporal-split validation across more tags (v7_0_4, v8_4_1).
Reuses validate_temporal derive functions; finds independent labels from v8_4_1 clearance."""
import json, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate_temporal as vt
advisories = Path(r"D:\secres\openemr-differential\workspace\advisories_all_states.json")
schema = Path(r"D:\secres\openemr-differential\workspace\config\rig_tables.txt")
ownership = Path(r"D:\secres\openemr-differential\workspace\config\ownership_cols2.tsv")
revisions = Path(r"D:\secres\openemr-differential\revisions")
split = "2026-07-01"
raw = json.loads(advisories.read_text(encoding="utf-8-sig"))
items = []
for it in raw:
    if isinstance(it, list): items.extend(it)
    elif isinstance(it, dict): items.append(it)
pre = [x for x in items if (x.get("published_at") or "")[:10] and x["published_at"][:10] < split]
post = [x for x in items if (x.get("published_at") or "")[:10] and x["published_at"][:10] >= split]
print("pre=%d post=%d" % (len(pre), len(post)), flush=True)
schema_set = set(l.strip().lower() for l in schema.read_text(encoding="utf-8-sig").splitlines() if l.strip())
sig = vt.final(vt.refine(vt.mine(pre), schema_set), vt.load_own(ownership))
print("pre-X signatures: tables=%d params=%d" % (len(sig["tables"]), len(sig["params"])), flush=True)
pre_paths = vt.adv_paths(pre)
post_paths = vt.adv_paths(post)
tags = ["v7_0_4", "v8_2_0", "v8_3_0", "v8_4_1", "v8_5_0"]
results = {}
with tempfile.TemporaryDirectory() as td:
    t = Path(td)
    sigp = t / "sig.json"; sigp.write_text(json.dumps(sig), encoding="utf-8")
    preadv = t / "pre.json"; preadv.write_text(json.dumps(pre), encoding="utf-8")
    for tag in tags:
        target = revisions / tag
        if not target.exists(): print(tag, "MISSING", flush=True); continue
        out = t / ("leads_" + tag + ".json")
        cmd = [sys.executable, str(vt.SCAN), "--target", str(target), "--advisories", str(preadv), "--output", str(out), "--signatures", str(sigp)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0: print(tag, "SCAN FAILED", r.stderr[:200], flush=True); continue
        d = json.loads(out.read_text(encoding="utf-8"))
        results[tag] = {l["file"]: l for l in d["leads"]}
        print("%-8s leads=%d" % (tag, len(d["leads"])), flush=True)
def cleared(f, tag):
    return tag in results and f not in results[tag]
print("\n=== v8_2_0 leads cleared at v8_3_0 (existing strong) ===", flush=True)
for f in sorted(results.get("v8_2_0", {})):
    if f not in pre_paths and cleared(f, "v8_3_0"): print("  %-55s postX=%s" % (f, f in post_paths))
print("\n=== NEW: v8_2_0 leads cleared at v8_4_1 but NOT v8_3_0 ===", flush=True)
for f in sorted(results.get("v8_2_0", {})):
    if f not in pre_paths and not cleared(f, "v8_3_0") and cleared(f, "v8_4_1"): print("  %-55s postX=%s" % (f, f in post_paths))
print("\n=== v7_0_4 leads cleared at v8_3_0 ===", flush=True)
for f in sorted(results.get("v7_0_4", {})):
    if f not in pre_paths and cleared(f, "v8_3_0"): print("  %-55s postX=%s" % (f, f in post_paths))
print("\n=== SUMMARY ===", flush=True)
s830 = [f for f in results.get("v8_2_0", {}) if f not in pre_paths and cleared(f, "v8_3_0")]
s841 = [f for f in results.get("v8_2_0", {}) if f not in pre_paths and not cleared(f, "v8_3_0") and cleared(f, "v8_4_1")]
s704 = [f for f in results.get("v7_0_4", {}) if f not in pre_paths and cleared(f, "v8_3_0")]
print("v8_2_0 cleared@v8_3_0:      %d" % len(s830))
print("v8_2_0 cleared@v8_4_1 (new): %d" % len(s841))
print("v7_0_4 cleared@v8_3_0:       %d" % len(s704))