"""Build table prefixes + taint-param regex from a signature dict."""
import re
BASE_PREFIXES = ["form_", "therapy_groups_", "patient_data", "insurance_data", "employer_data"]
BASE_PARAMS = ["id","form_id","formid","pid","patient_id","encounter","group_id","invoice_id","noteid","trans_id"]
def build(sig):
    prefixes = BASE_PREFIXES + [t for t in sig.get("tables", []) if t not in BASE_PREFIXES]
    allp = sorted(set(BASE_PARAMS + sig.get("params", [])), key=len, reverse=True)
    param_rx = re.compile(r"\$_(?:GET|POST|REQUEST)\[\s*[\x27\x22](?:" + "|".join(allp) + r")[\x27\x22]", re.I)
    return prefixes, param_rx