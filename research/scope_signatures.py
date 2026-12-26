import json, re
from pathlib import Path
import argparse
_ap = argparse.ArgumentParser()
_ap.add_argument("--input", type=Path, required=True)
_ap.add_argument("--ownership", type=Path, required=True)
_ap.add_argument("--output", type=Path, required=True)
A = _ap.parse_args()
sig = json.loads(A.input.read_text(encoding="utf-8"))
own = {}
for line in A.ownership.read_text(encoding="utf-8-sig").splitlines():
    parts = line.split("\t")
    if len(parts) == 2:
        own.setdefault(parts[0].lower(), set()).add(parts[1].lower())
PAT = {"pid","patient_id"}
FRM = {"form_id"}
ENC = {"encounter","group_id","therapy_group_id"}
patient, form, enc, none = [], [], [], []
for t in sig["tables"]:
    cols = own.get(t, set())
    if cols & PAT: patient.append(t)
    elif cols & FRM: form.append(t)
    elif cols & ENC: enc.append(t)
    else: none.append(t)
tc = sig["table_counts"]
def dump(name, lst):
    print("\n=== %s (%d) ===" % (name, len(lst)))
    for t in sorted(lst, key=lambda x: -tc[x]): print("  %-38s %3d  %s" % (t, tc[t], ",".join(sorted(own.get(t, [])))))
dump("PATIENT-SCOPED (pid/patient_id)", patient)
dump("FORM-SCOPED (form_id)", form)
dump("ENCOUNTER/GROUP-SCOPED", enc)
dump("EXCLUDED - no ownership key (not patient IDOR)", none)
RESERVED = {"void"}
params = [p for p in sig["params"] if p.lower() not in RESERVED]
final = sorted(set(patient + form + enc))
print("\n=== FINAL WRITE TARGETS: %d (from 121 validated, 646 raw) ===" % len(final))
print("=== FINAL PARAMS: %d ===" % len(params))
PREFIXES = ["form_","therapy_groups_","patient_data","insurance_data","employer_data"]
newly = [t for t in final if not any(t.startswith(x) or t == x for x in PREFIXES)]
print("\n=== NEWLY COVERED, OWNERSHIP-SCOPED (%d) ===" % len(newly))
for t in sorted(newly, key=lambda x: -tc[x]): print("  %-38s %3d" % (t, tc[t]))
out = {"tables": final, "params": params, "patient_scoped": patient, "form_scoped": form, "encounter_scoped": enc, "excluded_no_ownership": none, "new_tables": newly}
A.output.write_text(json.dumps(out, indent=2), encoding="utf-8")
print("\nWROTE config/advisory_signatures.json")