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
_BASE_REQ_KEYS = ["id","form_id","formid","pid","patient_id"]
PERSIST = re.compile(r"->\s*(?:persist|save|store|upsert)\s*\(")
FACTORY = re.compile(r"(?:createModel\s*\(|new\s+\w*Model\b|->\s*(?:load|find|fetch)\s*\()")
GUARD = re.compile(r"(?:EncounterFormAccess::\s*assertFormBelongsToSessionPatient\s*\(|assertFormBelongsToSessionPatient\s*\(|check_pid\s*\(|validate_pid\s*\()")
SKIP = {"vendor", "node_modules", "tests", ".git"}
_CACHE = {}
_READ_ERRORS = {}
def read_errors():
    """Index-read failures recorded by _text, keyed by absolute path.

    A file that cannot be read during class indexing previously vanished from
    the inheritance index as an empty string, with no accounting. Detection
    still fails open for that class (it cannot be resolved), but the failure is
    now surfaced through stats.read_errors so --fail-on-read-errors gates it:
    an incomplete index is not a clean result.
    """
    return dict(_READ_ERRORS)
def _text(p):
    if p not in _CACHE:
        try: _CACHE[p] = p.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            _CACHE[p] = ""; _READ_ERRORS[p] = type(e).__name__
    return _CACHE[p]
def _defs(idx, cls):
    """Normalize an index entry to a list of (path, parent) definitions."""
    ent = idx.get(cls)
    if ent is None: return []
    if isinstance(ent, tuple): return [ent]
    return list(ent)
def build_index(base):
    """Index EVERY class definition, not just the first per short name.

    Sorted traversal makes resolution deterministic: the old setdefault over an
    unsorted rglob let filesystem enumeration order pick which namesake won.
    Multiple definitions are retained so resolution can fail closed across them.
    """
    idx = {}
    _READ_ERRORS.clear()
    for p in sorted(base.rglob("*.php"), key=str):
        if set(p.relative_to(base).parts[:-1]) & SKIP: continue
        for m in CLASSDEF.finditer(_text(p)):
            idx.setdefault(m.group(1), []).append((p, m.group(2)))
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


def effective_all(cls, method, idx, depth=0):
    """Every resolution of cls::method across all same-name definitions.

    A guarded namesake must not mask an unguarded one: callers fail closed by
    flagging if ANY resolution is unguarded. Each definition's own inheritance
    chain is explored independently.
    """
    if depth > 6: return []
    out = []
    for p, parent in _defs(idx, cls):
        t = _text(p)
        span = _class_span(t, cls)
        search = t[span[0]:span[1] + 1] if span else t
        off = span[0] if span else 0
        hit = None
        for m in FUNC.finditer(search):
            if m.group(1) == method:
                hit = {"cls": cls, "file": p, "body": _body(search, m.end()),
                       "line": t.count(chr(10), 0, off + m.start()) + 1}
                break
        if hit: out.append(hit)
        elif parent: out.extend(effective_all(parent, method, idx, depth + 1))
    return out
def effective(cls, method, idx, depth=0):
    r = effective_all(cls, method, idx, depth)
    return r[0] if r else None


def analyze_handler(content, handler, base, idx):
    if not REACH.search(content): return []
    # String-aware comment stripping: the old regexes blanked comment markers
    # inside strings, so a URL in a string erased the rest of its line -
    # including the constructor/call chain that feeds resolution (false
    # negative). Same bug class as the fixed gates.strip_comments, which this
    # now delegates to instead of keeping a second, string-blind copy.
    t = strip_comments(content)
    req_id = _req_id()
    varmap = dict(ASSIGN_NEW.findall(t))
    pairs = [(varmap[m.group(1)], m.group(2)) for m in CALL.finditer(t) if m.group(1) in varmap]
    pairs += DIRECT_NEW.findall(t)
    out = []
    for cls, meth in sorted(set(pairs)):
        for eff in effective_all(cls, meth, idx):
            b = eff["body"]
            if req_id.search(b) and PERSIST.search(b) and (FACTORY.search(b) or _orm_construct(b, idx)) and not GUARD.search(b):
                out.append({"class": cls, "method": meth, "defined_in": eff["cls"],
                            "file": str(eff["file"].relative_to(base)).replace("\\", "/"), "line": eff["line"]})
    return out
from functools import lru_cache as _lru_cache


@_lru_cache(maxsize=1)
def _req_id():
    """Request-key regex for this lane, derived from the shipped config on first use.

    Resolved through the shared locator, so a non-editable install no longer
    leaves this lane on its base keys while the SQL lane uses the full config.
    Vocabulary construction is unchanged: this lane's own base keys, and the
    length-descending sort applies only when a config was found (the fallback
    keeps literal order).
    """
    import json as _json
    from pathlib import Path as _Path
    from idor_gates import find_signature_config
    keys = list(_BASE_REQ_KEYS)
    p = find_signature_config(_Path(__file__))
    if p is not None:
        _sig = _json.loads(p.read_text(encoding="utf-8"))
        keys = sorted(set(keys + _sig["params"]), key=len, reverse=True)
    return _mk_param_rx(keys)


def __getattr__(name):
    """REQ_ID resolves lazily to the DERIVED vocabulary.

    A module-level assignment would shadow this and silently expose the base
    keys, which is the defect being fixed.
    """
    if name == "REQ_ID":
        return _req_id()
    raise AttributeError("module %r has no attribute %r" % (__name__, name))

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
    for ent in _defs(idx, cls):
        if _is_orm_entity(ent[1], idx, depth + 1):
            return True
    return False


def _orm_construct(body, idx):
    """True if the method body constructs an ORM entity (e.g. new FormSOAP($_POST['id']))."""
    for m in NEW_IN_BODY.finditer(body):
        if _is_orm_entity(m.group(1), idx):
            return True
    return False
