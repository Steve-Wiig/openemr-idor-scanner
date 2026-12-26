import argparse, json, re
from pathlib import Path
_ap = argparse.ArgumentParser()
_ap.add_argument("--input", type=Path, required=True)
_ap.add_argument("--schema", type=Path, required=True)
_ap.add_argument("--output", type=Path, required=True)
A = _ap.parse_args()
sig = json.loads(A.input.read_text(encoding="utf-8"))
schema = set(l.strip().lower() for l in A.schema.read_text(encoding="utf-8-sig").splitlines() if l.strip())
print("SCHEMA TABLES", len(schema))
raw_t = sig["tables"]; raw_p = sig["params"]
tc = sig["table_counts"]; pc = sig["param_counts"]
valid = sorted([t for t in raw_t if t in schema], key=lambda t: -tc[t])
rejected = sorted([t for t in raw_t if t not in schema], key=lambda t: -tc[t])
print("\n=== SCHEMA-VALIDATED WRITE TARGETS (%d of %d) ===" % (len(valid), len(raw_t)))
for t in valid: print("  %-38s %3d" % (t, tc[t]))
print("\n=== REJECTED (not real tables, top 25) ===")
for t in rejected[:25]: print("  %-38s %3d" % (t, tc[t]))
ID_RX = re.compile(r"(?:id|uuid|enc)$", re.I)
params = sorted([p for p in raw_p if ID_RX.search(p)], key=lambda p: -pc[p])
print("\n=== IDENTIFIER-SHAPED PARAMS (%d of %d) ===" % (len(params), len(raw_p)))
for p in params: print("  %-30s %3d" % (p, pc[p]))
PREFIXES = ["form_", "therapy_groups_", "patient_data", "insurance_data", "employer_data"]
newly = [t for t in valid if not any(t.startswith(x) or t == x for x in PREFIXES)]
print("\n=== NEWLY COVERED TABLES (%d) - not matched by current PREFIXES ===" % len(newly))
for t in newly: print("  %-38s %3d" % (t, tc[t]))
cur_p = ["id","form_id","formid","pid","patient_id","encounter","group_id","invoice_id","noteid","trans_id"]
new_p = [p for p in params if p not in cur_p]
print("\n=== NEWLY COVERED PARAMS (%d) ===" % len(new_p))
print("  " + ", ".join(new_p))
out = {"tables": valid, "params": params, "new_tables": newly, "new_params": new_p, "table_counts": {t: tc[t] for t in valid}, "param_counts": {p: pc[p] for p in params}}
A.output.write_text(json.dumps(out, indent=2), encoding="utf-8")
print("\nWROTE config/derived_signatures_clean.json")