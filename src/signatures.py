"""Build table prefixes + taint-param regex from a signature dict."""
import re
from idor_gates import param_rx as _mk_param_rx
BASE_PREFIXES = ["form_", "therapy_groups_", "patient_data", "insurance_data", "employer_data"]
BASE_PARAMS = ["id","form_id","formid","pid","patient_id","encounter","group_id","invoice_id","noteid","trans_id"]
def build(sig):
    prefixes = BASE_PREFIXES + [t for t in sig.get("tables", []) if t not in BASE_PREFIXES]
    allp = sorted(set(BASE_PARAMS + sig.get("params", [])), key=len, reverse=True)
    param_rx = _mk_param_rx(allp)
    return prefixes, param_rx