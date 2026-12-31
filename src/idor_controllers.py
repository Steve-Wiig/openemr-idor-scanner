"""Controller-action persist detector for ORM chains."""
import re
from idor_gates import param_rx as _mk_param_rx, _balanced, strip_comments
Q = r"[\x27\x22]"
REACH = re.compile(r"(?:require_once|require|include_once|include)[^;]*globals\.php", re.I)
CLASSDEF = re.compile(r"(?m)^\s*(?:abstract\s+|final\s+)?class\s+(\w+)(?:\s+extends\s+(\w+))?")
FUNC = re.compile(r"function\s+(\w+)\s*\(")
ASSIGN_NEW = re.compile(r"\$(\w+)\s*=\s*new\s+(\w+)")
DIRECT_NEW = re.compile(r"\(\s*new\s+(\w+)\s*\)\s*->\s*(\w+)")
CALL = re.compile(r"\$(\w+)\s*->\s*(\w+)\s*\(")
REQ_ID = _mk_param_rx(["id","form_id","formid","pid","patient_id"])
PERSIST = re.compile(r"->\s*(?:persist|save|store|upsert)\s*\(")
FACTORY = re.compile(r"(?:createModel\s*\(|new\s+\w*Model\b|->\s*(?:load|find|fetch)\s*\()")
GUARD = re.compile(r"(?:EncounterFormAccess::\s*assertFormBelongsToSessionPatient\s*\(|assertFormBelongsToSessionPatient\s*\(|check_pid\s*\(|validate_pid\s*\()")
SKIP = {"vendor", "node_modules", "tests", ".git"}
_CACHE = {}
def _text(p):
    if p not in _CACHE:
        try: _CACHE[p] = p.read_text(encoding="utf-8", errors="replace")
        except Exception: _CACHE[p] = ""
    return _CACHE[p]
def build_index(base):
    idx = {}
    for p in base.rglob("*.php"):
        if set(p.relative_to(base).parts[:-1]) & SKIP: continue
        for m in CLASSDEF.finditer(_text(p)):
            idx.setdefault(m.group(1), (p, m.group(2)))
    return idx
def _body(text, sig_end):
    """Method body via the string/heredoc-aware walker. A brace inside a string
    previously closed the body early and dropped the persist call (false
    negative). The walker's cap is 200000 chars, up from the old 20000."""
    i = text.find("{", sig_end)
    if i < 0: return ""
    seg, _ = _balanced(text, i, "{", "}")
    return seg or ""
def _class_span(text, cls):
    """Brace span of the named class body, or None. String/heredoc-aware: a
    brace inside a string previously closed the span early, excluding later
    methods from resolution (false negative)."""
    for m in CLASSDEF.finditer(text):
        if m.group(1) != cls:
            continue
        i = text.find("{", m.end())
        if i < 0:
            continue
        seg, j = _balanced(text, i, "{", "}")
        return (i, j) if seg else None
    return None


def effective(cls, method, idx, depth=0):
    if depth > 6 or cls not in idx: return None
    p, parent = idx[cls]
    t = _text(p)
    span = _class_span(t, cls)
    search = t[span[0]:span[1] + 1] if span else t
    off = span[0] if span else 0
    for m in FUNC.finditer(search):
        if m.group(1) == method:
            return {"cls": cls, "file": p, "body": _body(search, m.end()),
                    "line": t.count(chr(10), 0, off + m.start()) + 1}
    if parent: return effective(parent, method, idx, depth + 1)
    return None


def analyze_handler(content, handler, base, idx):
    if not REACH.search(content): return []
    # String-aware comment stripping: the old regexes blanked comment markers
    # inside strings, so a URL in a string erased the rest of its line -
    # including the constructor/call chain that feeds resolution (false
    # negative). Same bug class as the fixed gates.strip_comments, which this
    # now delegates to instead of keeping a second, string-blind copy.
    t = strip_comments(content)
    varmap = dict(ASSIGN_NEW.findall(t))
    pairs = [(varmap[m.group(1)], m.group(2)) for m in CALL.finditer(t) if m.group(1) in varmap]
    pairs += DIRECT_NEW.findall(t)
    out = []
    for cls, meth in sorted(set(pairs)):
        eff = effective(cls, meth, idx)
        if not eff: continue
        b = eff["body"]
        if REQ_ID.search(b) and PERSIST.search(b) and (FACTORY.search(b) or _orm_construct(b, idx)) and not GUARD.search(b):
            out.append({"class": cls, "method": meth, "defined_in": eff["cls"],
                        "file": str(eff["file"].relative_to(base)).replace("\\", "/"), "line": eff["line"]})
    return out
import json as _json
from pathlib import Path as _Path
_SIGP = _Path(__file__).resolve().parents[1] / "config" / "advisory_signatures.json"
if _SIGP.exists():
    _sig = _json.loads(_SIGP.read_text(encoding="utf-8"))
    _rp = sorted(set(["id","form_id","formid","pid","patient_id"] + _sig["params"]), key=len, reverse=True)
    REQ_ID = _mk_param_rx(_rp)

# Legacy OpenEMR form entities are named Form<Name> and extend ORDataObject, which
# performs the unscoped write. Recognising construction structurally (via the parent
# chain) generalises across naming, instead of widening a name-suffix regex.
ORM_BASES = {"ORDataObject"}
NEW_IN_BODY = re.compile(r"\bnew\s+(\w+)\s*\(")


def _is_orm_entity(cls, idx, depth=0):
    """True if cls is an ORM entity: a *Model name, or its ancestry reaches an ORM base."""
    if depth > 6 or not cls:
        return False
    if cls.endswith("Model") or cls in ORM_BASES:
        return True
    ent = idx.get(cls)
    if not ent:
        return False
    return _is_orm_entity(ent[1], idx, depth + 1)


def _orm_construct(body, idx):
    """True if the method body constructs an ORM entity (e.g. new FormSOAP($_POST['id']))."""
    for m in NEW_IN_BODY.finditer(body):
        if _is_orm_entity(m.group(1), idx):
            return True
    return False
