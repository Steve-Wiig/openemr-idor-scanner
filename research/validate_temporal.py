"""Temporal-split validation: pre-X advisories build signatures, post-X advisories label.
Replicates mine->refine->final exactly. Self-contained; no miner dependency."""
import argparse, json, re, subprocess, sys, tempfile
from pathlib import Path
from collections import Counter
SCAN = Path(__file__).resolve().parents[1] / "src" / "scan.py"
TABLE_WRITE = re.compile(r"\b(?:UPDATE|DELETE\s+FROM|INSERT\s+INTO|REPLACE\s+INTO|INTO)\s+`?([a-z][a-z0-9_]{2,})`?", re.I)
TABLE_TICK = re.compile(r"`([a-z][a-z0-9_]{2,})`")
PARAM = re.compile(r"\$_(?:GET|POST|REQUEST)\[\s*[\x27\x22]([a-zA-Z_][a-zA-Z0-9_]*)[\x27\x22]\s*\]")
PATH_RX = re.compile(r"(?:interface|library|portal|src|htdocs|app|modules)/[^\s)`\x27\x22]+\.php")
STOP = {"the","and","for","set","values","where","from","into","table","select","update","delete","insert","null","true","false","this","that","with","join","left","order","group","limit","form","forms"}
ID_RX = re.compile(r"(?:id|uuid|enc)$", re.I)
PREFIXES = ["form_","therapy_groups_","patient_data","insurance_data","employer_data"]
BLOCK = {"layout_options","gacl_groups_aro_map","gacl_aro_groups_map","module_acl_group_settings"}
OWNKEY = {"pid","patient_id","foreign_id","form_id","encounter","encounter_id","group_id","therapy_group_id"}
RESERVED = {"void"}
def mine(items):
    tables, params = Counter(), Counter()
    for a in items:
        blob = (a.get("description") or "") + " " + (a.get("summary") or "")
        for m in TABLE_WRITE.finditer(blob):
            t = m.group(1).lower()
            if t not in STOP: tables[t] += 1
        for m in TABLE_TICK.finditer(blob):
            t = m.group(1).lower()
            if t not in STOP and ("_" in t or t.startswith("form")): tables[t] += 1
        for m in PARAM.finditer(blob): params[m.group(1)] += 1
    return {"tables": sorted(tables), "params": sorted(params), "tc": dict(tables), "pc": dict(params)}
def refine(sig, schema):
    valid = sorted([t for t in sig["tables"] if t in schema], key=lambda t: -sig["tc"][t])
    params = sorted([p for p in sig["params"] if ID_RX.search(p)], key=lambda p: -sig["pc"][p])
    return {"tables": valid, "params": params}
def final(sig, own):
    kept = [t for t in sig["tables"] if t not in BLOCK and own.get(t, set()) & OWNKEY]
    pcov = [t for t in sig["tables"] if any(t.startswith(x) or t == x for x in PREFIXES)]
    return {"tables": sorted(set(kept) | set(pcov)), "params": [p for p in sig["params"] if p.lower() not in RESERVED]}
def load_own(path):
    own = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        p = line.split("\t")
        if len(p) == 2: own.setdefault(p[0].lower(), set()).add(p[1].lower())
    return own
def adv_paths(items):
    out = set()
    for a in items:
        for p in PATH_RX.findall(a.get("description") or ""): out.add(p.rstrip(".,;:"))
    return out
def main():
    ap = argparse.ArgumentParser(description="Temporal-split validation.")
    ap.add_argument("--advisories", type=Path, required=True)
    ap.add_argument("--schema", type=Path, required=True)
    ap.add_argument("--ownership", type=Path, required=True)
    ap.add_argument("--revisions-dir", type=Path, required=True)
    ap.add_argument("--split", default="2026-07-01")
    ap.add_argument("--tags", nargs="+", default=["v8_2_0","v8_3_0","v8_4_1","v8_5_0"])
    ap.add_argument("--summary-json", type=Path, default=None,
                    help="Write counts as JSON (no paths unless --include-paths)")
    ap.add_argument("--include-paths", action="store_true",
                    help="Include file paths in the summary JSON (local use only)")
    a = ap.parse_args()
    raw = json.loads(a.advisories.read_text(encoding="utf-8-sig"))
    items = []
    if isinstance(raw, list):
        for it in raw:
            if isinstance(it, list): items.extend(it)
            elif isinstance(it, dict): items.append(it)
    pre = [x for x in items if (x.get("published_at") or "")[:10] and x["published_at"][:10] < a.split]
    post = [x for x in items if (x.get("published_at") or "")[:10] and x["published_at"][:10] >= a.split]
    print("split=%s pre=%d post=%d dateless=%d" % (a.split, len(pre), len(post), len(items)-len(pre)-len(post)), flush=True)
    schema = set(l.strip().lower() for l in a.schema.read_text(encoding="utf-8-sig").splitlines() if l.strip())
    sig = final(refine(mine(pre), schema), load_own(a.ownership))
    print("pre-X signatures: tables=%d params=%d" % (len(sig["tables"]), len(sig["params"])), flush=True)
    pre_paths, post_paths = adv_paths(pre), adv_paths(post)
    print("pre-X paths=%d post-X paths=%d" % (len(pre_paths), len(post_paths)), flush=True)
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        sigp = t / "sig.json"; sigp.write_text(json.dumps(sig), encoding="utf-8")
        preadv = t / "pre.json"; preadv.write_text(json.dumps(pre), encoding="utf-8")
        results = {}
        for tag in a.tags:
            target = a.revisions_dir / tag
            if not target.exists(): print(tag, "MISSING", flush=True); continue
            out = t / ("leads_" + tag + ".json")
            cmd = [sys.executable, str(SCAN), "--target", str(target), "--advisories", str(preadv), "--output", str(out), "--signatures", str(sigp)]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode != 0: print(tag, "SCAN FAILED", r.stderr[:200], flush=True); continue
            d = json.loads(out.read_text(encoding="utf-8"))
            results[tag] = {l["file"]: l for l in d["leads"]}
            print("%-8s leads=%d" % (tag, len(d["leads"])), flush=True)
    base = a.tags[0]
    if base not in results: print("no base tag results"); return
    print("\n=== STRONG INDEPENDENT LABELS (not in pre-X paths, cleared at v8_3_0) ===", flush=True)
    strong = []
    for f in sorted(results[base]):
        if f not in pre_paths and "v8_3_0" in results and f not in results["v8_3_0"]:
            strong.append(f); print("  %-55s postX=%s" % (f, f in post_paths))
    print("strong labels: %d" % len(strong))
    later = []
    print("\n=== ADDITIONAL CLEARED AT v8_4_1 (present at v8_3_0, gone at v8_4_1) ===", flush=True)
    for f in sorted(results[base]):
        if (f not in pre_paths and "v8_3_0" in results and f in results["v8_3_0"]
                and "v8_4_1" in results and f not in results["v8_4_1"]):
            later.append(f); print("  " + f)
    print("additional cleared at v8_4_1: %d" % len(later))
    print("\n=== WEAK CANDIDATES (in post-X paths, persist at v8_5_0) ===", flush=True)
    weak = []
    for f in sorted(results[base]):
        if f in post_paths and f not in pre_paths and "v8_5_0" in results and f in results["v8_5_0"]:
            weak.append(f); print("  " + f)
    print("weak candidates: %d" % len(weak))
    print("\n=== TRIAGE QUEUE (leads not in post-X paths; manual/rig adjudication) ===", flush=True)
    triage = []
    for f, l in sorted(results[base].items()):
        if f not in post_paths:
            triage.append(f); print("  %-55s method=%s" % (f, l.get("method", "")))
    print("triage queue: %d" % len(triage))
    if a.summary_json:
        head = subprocess.run(["git","rev-parse","HEAD"],capture_output=True,text=True,
                              cwd=str(Path(__file__).resolve().parents[1]))
        summary = {"scanner_commit": (head.stdout or "").strip(),
                   "split": a.split, "tags": a.tags,
                   "advisories": {"pre": len(pre), "post": len(post),
                                  "dateless": len(items)-len(pre)-len(post)},
                   "signature_tables": len(sig["tables"]),
                   "signature_params": len(sig["params"]),
                   "leads": {t: len(results[t]) for t in results},
                   "counts": {"strong": len(strong), "additional_v8_4_1": len(later),
                              "weak": len(weak), "triage": len(triage),
                              "union": len(set(strong)|set(later)|set(weak)|set(triage))}}
        if a.include_paths:
            summary["paths"] = {"strong": strong, "additional_v8_4_1": later,
                                "weak": weak, "triage": triage}
        a.summary_json.parent.mkdir(parents=True, exist_ok=True)
        a.summary_json.write_text(json.dumps(summary, indent=2)+"\n", encoding="utf-8")
        print("summary -> %s%s" % (a.summary_json, " (WITH PATHS - local only)" if a.include_paths else ""))
if __name__ == "__main__":
    main()