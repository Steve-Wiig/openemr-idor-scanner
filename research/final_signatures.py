import argparse, json
from pathlib import Path
_ap = argparse.ArgumentParser()
_ap.add_argument("--input", type=Path, required=True)
_ap.add_argument("--ownership", type=Path, required=True)
_ap.add_argument("--output", type=Path, required=True)
A = _ap.parse_args()
sig = json.loads(A.input.read_text(encoding="utf-8"))
own = {}
for line in A.ownership.read_text(encoding="utf-8-sig").splitlines():
    p = line.split("\t")
    if len(p) == 2: own.setdefault(p[0].lower(), set()).add(p[1].lower())
BLOCK = {"layout_options","gacl_groups_aro_map","gacl_aro_groups_map","module_acl_group_settings"}
PAT = {"pid","patient_id","foreign_id"}
FRM = {"form_id"}
ENC = {"encounter","encounter_id","group_id","therapy_group_id"}
kept, blocked, noown = [], [], []
for t in sig["tables"]:
    if t in BLOCK: blocked.append(t); continue
    c = own.get(t, set())
    if c & (PAT | FRM | ENC): kept.append(t)
    else: noown.append(t)
tc = sig["table_counts"]
PREFIXES = ["form_","therapy_groups_","patient_data","insurance_data","employer_data"]
prefix_covered = [t for t in sig["tables"] if any(t.startswith(x) or t == x for x in PREFIXES)]
final = sorted(set(kept) | set(prefix_covered))
newly = [t for t in final if t not in prefix_covered]
print("BLOCKED (proven semantic collision):", sorted(blocked))
print("\nNO OWNERSHIP KEY (%d):" % len(noown))
for t in sorted(noown, key=lambda x: -tc[x]): print("   %-38s %3d" % (t, tc[t]))
print("\nRESCUED by foreign_id/encounter_id:")
for t in sorted(kept, key=lambda x: -tc[x]):
    c = own.get(t, set())
    if (c & {"foreign_id","encounter_id"}) and not (c & {"pid","patient_id","form_id","encounter","group_id"}):
        print("   %-38s %3d  %s" % (t, tc[t], ",".join(sorted(c))))
print("\nFINAL WRITE TARGETS: %d  (prefix-covered %d + newly %d)" % (len(final), len(prefix_covered), len(newly)))
print("\nNEWLY COVERED (%d):" % len(newly))
for t in sorted(newly, key=lambda x: -tc[x]): print("   %-38s %3d  %s" % (t, tc[t], ",".join(sorted(own.get(t, [])))))
RESERVED = {"void"}
params = [p for p in sig["params"] if p.lower() not in RESERVED]
out = {"tables": final, "params": params, "newly_covered": newly, "blocked": sorted(blocked), "no_ownership_key": noown, "prefixes": PREFIXES}
A.output.write_text(json.dumps(out, indent=2), encoding="utf-8")
print("\nWROTE config/advisory_signatures_final.json")