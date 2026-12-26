"""Mine advisory bodies for detection signatures: write-target tables + taint-source params."""
import argparse, json, re
from pathlib import Path
from collections import Counter
_ap = argparse.ArgumentParser()
_ap.add_argument("--advisories", type=Path, required=True)
_ap.add_argument("--output", type=Path, required=True)
A = _ap.parse_args()
raw = json.loads(A.advisories.read_text(encoding="utf-8-sig"))
items = []
if isinstance(raw, list):
    for it in raw:
        if isinstance(it, list): items.extend(it)
        elif isinstance(it, dict): items.append(it)
# DISCLOSURE GUARD: never mine unpublished advisories. Triage/draft advisories have
# published_at = null; including them leaks non-public finding identifiers into public
# signature artifacts. Set --allow-unpublished only for explicitly local-only runs.
_ap.add_argument("--allow-unpublished", action="store_true",
                 help="DANGER: include dateless/unpublished advisories (local-only use)")
TABLE_WRITE = re.compile(r"\b(?:UPDATE|DELETE\s+FROM|INSERT\s+INTO|REPLACE\s+INTO|INTO)\s+`?([a-z][a-z0-9_]{2,})`?", re.I)
TABLE_TICK = re.compile(r"`([a-z][a-z0-9_]{2,})`")
PARAM = re.compile(r"\$_(?:GET|POST|REQUEST)\[\s*[\x27\x22]([a-zA-Z_][a-zA-Z0-9_]*)[\x27\x22]\s*\]")
STOP = {"the","and","for","set","values","where","from","into","table","select","update","delete","insert","null","true","false","this","that","with","join","left","order","group","limit","form","forms"}
if not A.allow_unpublished:
    _before = len(items)
    items = [x for x in items if (x.get("published_at") or "")[:10]]
    print("DISCLOSURE GUARD: dropped %d unpublished advisories" % (_before - len(items)))
tables = Counter(); params = Counter(); tsrc = {}; psrc = {}
for a in items:
    blob = (a.get("description") or "") + " " + (a.get("summary") or "")
    gid = a.get("ghsa_id")
    for m in TABLE_WRITE.finditer(blob):
        t = m.group(1).lower()
        if t not in STOP: tables[t]+=1; tsrc.setdefault(t,set()).add(gid)
    for m in TABLE_TICK.finditer(blob):
        t = m.group(1).lower()
        if t not in STOP and ("_" in t or t.startswith("form")): tables[t]+=1; tsrc.setdefault(t,set()).add(gid)
    for m in PARAM.finditer(blob):
        p = m.group(1); params[p]+=1; psrc.setdefault(p,set()).add(gid)
print("ADVISORIES", len(items))
print("\n=== DERIVED WRITE-TARGET TABLES (%d) ===" % len(tables))
for t,c in tables.most_common(60): print("  %-38s %3d  %s" % (t, c, ",".join(sorted(tsrc[t])[:3])))
print("\n=== DERIVED TAINT-SOURCE PARAMS (%d) ===" % len(params))
for p,c in params.most_common(60): print("  %-30s %3d  %s" % (p, c, ",".join(sorted(psrc[p])[:3])))
out = {"tables": sorted(tables), "params": sorted(params), "table_counts": dict(tables), "param_counts": dict(params)}
A.output.write_text(json.dumps(out, indent=2), encoding="utf-8")
print("\nWROTE config/derived_signatures.json")