"""Ownership gate v2: per-occurrence bind resolution + provenance."""
import re
Q = r"[\x27\x22]"
SESSION_RX = re.compile(r"(?:\$_SESSION\[\s*" + Q + r"(?:pid|therapy_group)" + Q + r"\s*\]|->get\(\s*" + Q + r"(?:pid|therapy_group)" + Q + r"\s*\)|PatientSessionUtil::getPid\s*\(\s*\))")
REQUEST_RX = re.compile(r"(?:\$_(?:GET|POST|REQUEST|COOKIE)\s*\[|filter_input\s*\(\s*INPUT_(?:GET|POST|REQUEST|COOKIE)\s*,|->\s*(?:query|request)\s*->\s*(?:getString|getInt|getBoolean|get|all)\s*\()")
GUARD_RX = re.compile(r"EncounterFormAccess::assertFormBelongsToSessionPatient\s*\(")
ASSIGN_RX = re.compile(r"\$(\w+)\s*=(?![=>])\s*([^;{}]{0,300})")
WRITE_RX = re.compile(r"\b(?:UPDATE|DELETE\s+FROM|INSERT\s+INTO|REPLACE\s+INTO)\s+`?(\w+)`?", re.I)
# Writes whose table is a variable: the detector cannot name the target and never
# emits these. Counted so the blind spot is a number rather than prose.
DYNAMIC_WRITE_RX = re.compile(r"\b(?:UPDATE|DELETE\s+FROM|INSERT\s+INTO|REPLACE\s+INTO)\s+\$", re.I)
CALL_RX = re.compile(r"(?:sqlStatement|sqlQuery|sqlInsert|QueryUtils::\w+)\s*\(")
DBFN_RX = re.compile(r"(?:sqlQuery|sqlStatement|fetchSingleValue|querySingleRow|fetchRecords)\s*\(")
def _blank(m):
    return re.sub(r"[^\n]", " ", m.group(0))
_COMMENT_TOKEN = re.compile(r"""['"]|<<<|/\*|//|#""")


def _blank_comment(span):
    """Blank a comment, preserving newlines so line numbers stay accurate."""
    return "".join("\n" if ch == "\n" else " " for ch in span)


def strip_comments(text):
    """Blank PHP comments without touching string literals or heredoc bodies.

    Regex-only stripping mistook comment markers inside strings for real comments:
    a URL in a string ("https://...") blanked the rest of its line, and stray block
    markers could blank a span covering a parameter read. Either made an analysed
    file look clean - a false negative. This walks the token positions once, skips
    strings and heredocs, and blanks only genuine comments. A '#' starts a comment
    only at line start, as before.
    """
    out = []
    pos = 0
    n = len(text)
    for m in _COMMENT_TOKEN.finditer(text):
        i = m.start()
        if i < pos:
            continue
        out.append(text[pos:i])
        tok = m.group(0)
        if tok in ("'", '"'):
            j = _skip_string(text, i)
            out.append(text[i:j]); pos = j
        elif tok == "<<<":
            j = _skip_heredoc(text, i)
            if j > i:
                out.append(text[i:j]); pos = j
            else:
                out.append(tok); pos = i + 3
        elif tok == "/*":
            e = text.find("*/", i + 2)
            e = n if e < 0 else e + 2
            out.append(_blank_comment(text[i:e])); pos = e
        elif tok == "//":
            e = text.find("\n", i)
            e = n if e < 0 else e
            out.append(_blank_comment(text[i:e])); pos = e
        else:
            ls = text.rfind("\n", 0, i) + 1
            if not text[ls:i].strip():
                e = text.find("\n", i)
                e = n if e < 0 else e
                out.append(_blank_comment(text[i:e])); pos = e
            else:
                out.append(tok); pos = i + 1
    out.append(text[pos:])
    return "".join(out)
def _skip_string(s, i):
    """Index just past a quoted PHP string literal, honouring backslash escapes."""
    q = s[i]; i += 1; n = len(s)
    while i < n:
        if s[i] == "\\": i += 2; continue
        if s[i] == q: return i + 1
        i += 1
    return n


def _skip_heredoc(s, i):
    """If a heredoc/nowdoc starts at i, index just past its body; otherwise i."""
    m = re.match(r"<<<[ \t]*([\x27\x22]?)(\w+)\1\r?\n", s[i:])
    if not m: return i
    body = i + m.end()
    close = re.search(r"(?m)^[ \t]*" + re.escape(m.group(2)) + r"\b", s[body:])
    return body + close.end() if close else len(s)


def _balanced(text, start, op, cl):
    """Balanced bracket span, ignoring delimiters inside strings and heredoc bodies."""
    depth = 0
    i = start
    limit = min(len(text), start + 200000)
    while i < limit:
        c = text[i]
        if c in "\x27\x22":
            i = _skip_string(text, i); continue
        if text[i:i + 3] == "<<<":
            j = _skip_heredoc(text, i)
            if j > i: i = j; continue
        if c == op: depth += 1
        elif c == cl:
            depth -= 1
            if depth == 0: return text[start:i + 1], i
        i += 1
    return None, -1
def _split_args(s):
    """Split top-level comma-separated args; quoted strings and heredoc/nowdoc
    bodies are single tokens so their internal commas do not split the args.
    String skipping delegates to _skip_string (escape-aware): the old inline
    quote toggle closed a string at an escaped quote and left the splitter in a
    phantom string, merging the remaining args and losing bind variables."""
    out, depth, cur = [], 0, ""
    i, n = 0, len(s)
    while i < n:
        ch = s[i]
        if s[i:i+3] == "<<<":
            m = re.match(r"<<<[ \t]*(['\x22]?)(\w+)\1\r?\n", s[i:])
            if m:
                label = m.group(2); body = i + m.end()
                close = re.search(r"(?m)^[ \t]*" + re.escape(label) + r"\b", s[body:])
                end = body + close.end() if close else n
                cur += s[i:end]; i = end; continue
        if ch in "'\x22":
            j = _skip_string(s, i)
            cur += s[i:j]; i = j; continue
        if ch in "([{": depth += 1
        elif ch in ")]}": depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
        else:
            cur += ch
        i += 1
    if cur.strip(): out.append(cur.strip())
    return out
def call_sites(text):
    sites = []
    for m in CALL_RX.finditer(text):
        op = text.find("(", m.end() - 1)
        if op < 0: continue
        body, end = _balanced(text, op, "(", ")")
        if body is None: continue
        sites.append({"start": op, "end": end, "args": _split_args(body[1:-1])})
    return sites
def resolve_provenance(text):
    assigns = {}
    for m in ASSIGN_RX.finditer(text):
        assigns.setdefault(m.group(1), []).append(m.group(2))
    sess, taint, row = set(), set(), set()
    for v, ex in assigns.items():
        for e in ex:
            if SESSION_RX.search(e): sess.add(v)
            if REQUEST_RX.search(e): taint.add(v)
    for v, ex in assigns.items():
        for e in ex:
            if DBFN_RX.search(e) and (REQUEST_RX.search(e) or any(("$" + t) in e for t in taint)): row.add(v)
    for _ in range(3):
        for v, ex in assigns.items():
            if v in sess: continue
            for e in ex:
                if any(r in taint or r in row for r in re.findall(r"\$(\w+)", e)): taint.add(v)
    # Session provenance propagates through direct-copy aliases, symmetric with
    # the taint loop above. Last assignment wins; tainted vars never gain trust.
    for _ in range(3):
        for v, ex in assigns.items():
            if v in sess or v in taint:
                continue
            rhs = ex[-1].strip()
            if rhs.startswith("$") and rhs[1:] in sess:
                sess.add(v)
    own = set()
    for v, ex in assigns.items():
        for e in ex:
            if OWN_RX.search(e): own.add(v)
    assign_sess = set()
    for v, ex in assigns.items():
        for e in ex:
            if SESSION_ASSIGN_RX.search(e) and not REQUEST_RX.search(e): assign_sess.add(v)
    own |= (set(OBJ_CREATE_RX.findall(text)) - set(OBJ_LOAD_RX.findall(text)) - set(NEW_REQ_RX.findall(text)))
    return sess, taint, row, own, sorted(assign_sess)
def bind_vars(text, expr, pos):
    if expr is None: return set(), False
    ex = expr.strip()
    if re.fullmatch(r"\$\w+", ex):
        v = ex[1:]
        _lits = _bind_array_literals(text, v, pos)
        start = _lits[-1][0] if _lits else 0
        acc = [_lits[-1][1]] if _lits else []
        for m in re.finditer(r"\$" + v + r"\[\]\s*=\s*([^;]{0,200})", text):
            if start <= m.start() < pos: acc.append(m.group(1))
        for m in re.finditer(r"array_push\s*\(\s*\$" + v + r"\s*,([^;]{0,900})", text):
            if start <= m.start() < pos: acc.append(m.group(1))
        blob = " ".join(acc)
    else:
        blob = ex
    return set(re.findall(r"\$(\w+)", blob)), bool(SESSION_RX.search(blob))
# Whole-bag handoff: the request bag itself is passed on (typically to a parser or
# DTO), so no identifier key is read in this file. The negative lookahead keeps
# bag ACCESSORS out - those are matched by the keyed alternative below, which
# still requires an identifier key.
BAG_HANDOFF_RX = re.compile(
    r"CurrentRequest::get\s*\(\s*\)\s*->\s*(?:query|request)\b(?!\s*->)", re.I)


def param_rx(keys):
    """Request-source gate: keyed reads, plus whole-bag handoff.

    Delegates the keyed pattern unchanged and adds one alternative. When the bag
    is handed off the keys are not visible in this file, so the gate cannot
    require them; the ownership lane's fail-closed treatment of an untrusted or
    unresolved write key is what prevents that from becoming a blanket pass.
    Single source of truth: every construction site calls this.
    """
    keyed = _param_rx_keyed(keys)
    return re.compile("(?:" + keyed.pattern + ")|(?:" + BAG_HANDOFF_RX.pattern + ")", re.I)


def _param_rx_keyed(keys):
    """Request-source pattern for the given identifier keys.

    Covers superglobal subscripts, filter_input(), and request-object bag accessors
    (->query->/->request-> getString/getInt/getBoolean/get/all), the idiom OpenEMR is
    migrating to. A bare ->get() is deliberately NOT matched: it would collide with
    session wrappers. Single source of truth so the construction sites cannot drift.
    Keys are required so a non-identifier key does not satisfy the gate.
    """
    k = "|".join(keys)
    q = r"[\x27\x22]"
    return re.compile(
        r"(?:\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*" + q + r"(?:" + k + r")" + q
        + r"|filter_input\s*\(\s*INPUT_(?:GET|POST|REQUEST|COOKIE)\s*,\s*" + q + r"(?:" + k + r")" + q
        + r"|->\s*(?:query|request)\s*->\s*(?:getString|getInt|getBoolean|get|all)\s*\(\s*" + q + r"(?:" + k + r")" + q + r")",
        re.I)


def analyze(content, prefixes):
    text = strip_comments(content)
    sess, taint, row, own, assign_sess = resolve_provenance(text)
    sites = call_sites(text)
    spans = _func_spans(text)
    toplevel = _blank_spans(text, spans)
    guarded, unguarded = [], []
    for m in WRITE_RX.finditer(text):
        t = m.group(1)
        if not any((t.startswith(x) if x.endswith("_") else t == x) for x in prefixes) or t.endswith("_prefs"): continue
        p = m.start()
        binds, src, bpos = None, "none", p
        # Innermost enclosing call, not the first in text order: a wrapper such as
        # QueryUtils::inTransaction(function () { ... }) spans the inner write and
        # would otherwise supply its own (single) argument as the bind array,
        # losing the real binds and preventing a guard from attaching to the key.
        _inner = None
        for s in sites:
            if s["start"] < p < s["end"]:
                # A closure literal as the first argument marks a wrapper, not a
                # SQL call: accepting it yields binds="" and blocks the SQL-variable
                # fallback below, losing the real bind array of a var-assigned write.
                _a0 = s["args"][0].strip() if s["args"] else ""
                if re.match(r"(?:function\b|fn\s*\()", _a0):
                    continue
                if _inner is None or (s["end"] - s["start"]) < (_inner["end"] - _inner["start"]):
                    _inner = s
        if _inner is not None:
            binds = _inner["args"][1] if len(_inner["args"]) > 1 else ""
            src, bpos = "inline-call", _inner["start"]
        if binds is None:
            sqlvars = re.findall(r"\$(\w+)\s*=\s*[^;]{0,200}$", text[max(0, p - 300):p])
            if sqlvars:
                for s in sites:
                    if s["start"] > p and s["args"] and s["args"][0].strip() == "$" + sqlvars[-1]:
                        binds = s["args"][1] if len(s["args"]) > 1 else ""
                        src, bpos = "var:" + sqlvars[-1], s["start"]; break
        vs, inline = bind_vars(text, binds, bpos)
        tail = text[p:]
        _semi = tail.find(";")
        tail = tail[:_semi] if _semi > 0 else tail[:1200]
        # PHP concatenation splits one statement across literals:
        #   "UPDATE ... WHERE " . "pid = ? AND id = ?"
        # WHERE extraction stopped at the closing quote, so a patient-scoped write
        # read as unscoped whenever a request-supplied key shared the WHERE. Merge
        # adjacent literals (quote . quote) before extraction. A concatenation with
        # a variable between literals is not adjacent and is deliberately untouched.
        tail = re.sub(r"[\x27\x22]\s*\.\s*[\x27\x22]", "", tail)
        wm = re.search(r"\bWHERE\b", tail, re.I)
        where = ""
        if wm:
            where = re.split(r"[;\x27\x22]", tail[wm.end():wm.end() + 400])[0]
        # The WHERE fragment can be incomplete: SQL assembled with .= appends is
        # cut at the first statement terminator, and extraction is capped at 400
        # chars. In those cases an empty fragment is NOT evidence that the write
        # is unscoped, so the reason is marked unreliable rather than asserted.
        _where_trunc = False
        if src.startswith("var:"):
            if re.search(r"\$" + re.escape(src[4:]) + r"\s*\.=", text):
                _where_trunc = True
        _ls = text.rfind("\n", 0, p) + 1
        if ".=" in text[_ls:p]:
            _where_trunc = True
        if wm and len(tail[wm.end():wm.end() + 400]) >= 400:
            _where_trunc = True
        scoped = bool(re.search(r"\b(?:pid|group_id|therapy_group_id|patient_id)\s*=\s*\?", where, re.I))
        verb = m.group(0).split()[0].upper()
        sess_bound = inline or bool(vs & ((sess | own | set(assign_sess)) - taint))
        scope, scope_start = _scope(text, p, spans, toplevel)
        guard_match = GUARD_RX.search(scope)
        guard_here = False
        if guard_match:
            # Position of the CURRENT write within its scope (not the first write)
            write_pos = p - scope_start
            # Guard only counts if it appears before the write
            if guard_match.start() < write_pos:
                guard_arg = re.search(r"(\$[a-zA-Z_][a-zA-Z0-9_]*)", scope[guard_match.end():guard_match.end() + 60])
                if guard_arg:
                    gvar = guard_arg.group(1)
                    write_key_vars = set()
                    if where:
                        write_key_vars |= set(re.findall(r"\$[a-zA-Z_][a-zA-Z0-9_]*", where))
                    _nbg = tail[:wm.start()].count("?") if wm else 0
                    write_key_vars |= {"$" + v for v in _where_bind_vars(binds, _nbg)}
                    if verb in ("INSERT", "REPLACE") and binds:
                        write_key_vars |= set(re.findall(r"\$[a-zA-Z_][a-zA-Z0-9_]*", binds))
                    # A key var is covered when its LAST assignment before the write
                    # is a direct copy of the guarded value. Taint is irrelevant here:
                    # an alias legitimately carries request data; the guard is what
                    # establishes ownership. Last-assignment-wins so a later reassign
                    # from a request source cannot inherit protection.
                    last_rhs = {}
                    for am in re.finditer(r"\$([a-zA-Z_][a-zA-Z0-9_]*)\s*=(?![=>])\s*([^;]{0,300});", scope):
                        if am.start() < write_pos:
                            last_rhs[am.group(1)] = am.group(2).strip()
                    alias = {gvar}
                    for _ in range(3):
                        for _v, _rhs in last_rhs.items():
                            if _rhs in alias:
                                alias.add("$" + _v)
                    guard_here = bool(alias & write_key_vars)
                else:
                    guard_here = True
            else:
                guard_here = False
        _nb = tail[:wm.start()].count("?") if wm else 0
        _wv = _where_bind_vars(binds, _nb)
        _trusted = (sess | own | set(assign_sess)) - taint
        _own_keyed = bool(_wv) and _wv <= _trusted
        if verb in ("INSERT", "REPLACE"):
            _io = _insert_owner_trusted(tail, binds, _trusted, text, bpos)
            base_ok = sess_bound if _io is None else _io
            if not base_ok and verb == "INSERT" and _own_insert_session_bound(text, p, tail, _trusted):
                base_ok = True
        else:
            base_ok = (scoped and _scoped_key_trusted(binds, _nb, where, _trusted)) or _own_keyed
        ok = base_ok or guard_here
        ln = text.count(chr(10), 0, p) + 1
        (guarded if ok else unguarded).append((t, ln, src, sorted(vs), where.strip()[:80], verb, _where_trunc))
    return {"explicit_guard": bool(GUARD_RX.search(text)), "session_vars": sorted(sess),
            "tainted_vars": sorted(taint), "row_vars": sorted(row), "own_vars": sorted(own), "assigned_session_vars": assign_sess,
            "guarded_writes": guarded, "unguarded_writes": unguarded}
def owns(content, prefixes):
    r = analyze(content, prefixes)
    return r["explicit_guard"] or (not r["unguarded_writes"] and bool(r["guarded_writes"]))
def _func_spans(text):
    """Function-body spans via the string/heredoc-aware walker. A brace inside
    a string previously closed the span early, leaving an uninvoked guard
    definition visible to include-guard resolution (false negative). The
    walker's cap is 200000 chars, up from the old 20000."""
    spans = []
    for m in re.finditer(r"\bfunction\s+\w+\s*\(", text):
        i = text.find("{", m.end())
        if i < 0: continue
        seg, j = _balanced(text, i, "{", "}")
        if seg:
            spans.append((i, j))
    return spans
def _blank_spans(text, spans):
    out = list(text)
    for a, b in spans:
        for k in range(a, b + 1):
            if out[k] != "\n": out[k] = " "
    return "".join(out)
def _scope(text, p, spans, toplevel):
    inner = None
    for a, b in spans:
        if a <= p <= b:
            if inner is None or (b - a) < (inner[1] - inner[0]): inner = (a, b)
    if inner: return text[inner[0]:inner[1] + 1], inner[0]
    return toplevel, 0
OWN_RX = re.compile(r"(?:sqlInsert\s*\(|sqlInsertReturnId|generateId\s*\(|LAST_INSERT_ID)")
SESSION_ASSIGN_RX = re.compile(r"\$_SESSION\[\s*[\x27\x22](?:pid|therapy_group|patient_id)[\x27\x22]\s*\]|->get\(\s*[\x27\x22](?:pid|therapy_group|patient_id)[\x27\x22]\s*\)|PatientSessionUtil::getPid\s*\(\s*\)")
def resolve_include_guard(content, handler_path, target):
    from pathlib import Path
    try:
        here = Path(handler_path).parent
    except Exception:
        return False
    for m in re.finditer(r"(?:require_once|require|include_once|include)\s*\(?\s*([^;)]+)\)?\s*;", content):
        expr = m.group(1)
        qm = re.search(r"[\x27\x22]([^\x27\x22]+)[\x27\x22]", expr)
        if not qm: continue
        frag = qm.group(1).lstrip("/")
        for c in [here/frag, target/frag]:
            if c.exists():
                try:
                    _it = c.read_text(encoding="utf-8", errors="replace")
                    _sp = _func_spans(_it)
                    if GUARD_RX.search(_blank_spans(_it, _sp)): return True
                except Exception: pass
                break
    return False
OBJ_CREATE_RX = re.compile(r"\$(\w+)\s*->\s*(?:createDocument|create|insert|add|save|persist|store)\s*\(")
OBJ_LOAD_RX = re.compile(r"\$(\w+)\s*->\s*(?:load|find|fetch|getById|loadById|findBy|retrieve)\s*\(")
NEW_REQ_RX = re.compile(r"\$(\w+)\s*=\s*new\s+\w+\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)")
def _scoped_key_trusted(binds_expr, n_before, where, trusted):
    if not binds_expr or not where: return False
    m = re.search(r"\b(?:pid|group_id|therapy_group_id|patient_id)\s*=\s*\?", where, re.I)
    if not m: return False
    idx = n_before + where[:m.start()].count("?")
    s = binds_expr.strip()
    if s.startswith("["): s = s[1:]
    if s.endswith("]"): s = s[:-1]
    parts = _split_args(s)
    if idx >= len(parts): return False
    x = parts[idx]
    if REQUEST_RX.search(x): return False
    if SESSION_RX.search(x): return True
    names = set(re.findall(r"\$(\w+)", x))
    return bool(names) and names <= trusted

def _where_bind_vars(binds_expr, n_before):
    if not binds_expr: return set()
    s = binds_expr.strip()
    if s.startswith("["): s = s[1:]
    if s.endswith("]"): s = s[:-1]
    parts = _split_args(s)
    if len(parts) <= n_before: return set()
    wv = set()
    for x in parts[n_before:]:
        wv |= set(re.findall(r"\$(\w+)", x))
    return wv

OWNER_COLS = ("pid", "patient_id", "group_id", "therapy_group_id")

def _own_insert_session_bound(text, p, tail, trusted):
    """True when an INSERT creates a fresh row (no id/ownership column) whose
    server-generated id is registered to the session patient via addForm. Such a
    write cannot overwrite a foreign record: the id is server-created and the
    patient is session-bound. INSERT only - REPLACE can target an existing row via
    a unique key, and UPDATE/DELETE are never cleared here."""
    verb_m = re.match(r"\s*(INSERT|REPLACE|UPDATE|DELETE)", tail, re.I)
    if not verb_m or verb_m.group(1).upper() != "INSERT":
        return False
    cm = re.search(r"INSERT\s+INTO\s+`?\w+`?\s*\(([^)]*)\)", tail, re.I)
    if not cm:
        return False
    cols = [c.strip().strip("`").lower() for c in cm.group(1).split(",")]
    if "id" in cols or any(c in OWNER_COLS for c in cols):
        return False
    rm = re.search(r"\$(\w+)\s*=\s*(?:QueryUtils::)?sqlInsert\s*\(", text[p:])
    if not rm:
        return False
    result_var = rm.group(1)
    for am in re.finditer(r"addForm\s*\(([^;]*)\)", text[p:]):
        args = _split_args(am.group(1))
        if len(args) < 5:
            continue
        if result_var not in re.findall(r"\$(\w+)", args[2]):
            continue
        pid_arg = args[4]
        if REQUEST_RX.search(pid_arg):
            return False
        pvars = set(re.findall(r"\$(\w+)", pid_arg))
        if SESSION_RX.search(pid_arg) or (pvars and pvars <= trusted):
            return True
    return False


def _insert_owner_trusted(tail, binds_expr, trusted, text="", pos=0):
    """Map INSERT/REPLACE column list to bind positions and judge the ownership
    column specifically. Returns True/False when determinable, else None."""
    m = re.search(r"(?:INSERT|REPLACE)\s+INTO\s+`?\w+`?\s*\(([^)]*)\)", tail, re.I)
    if not m:
        return None
    cols = [c.strip().strip("`").strip().lower() for c in m.group(1).split(",")]
    oi = None
    for i, c in enumerate(cols):
        if c in OWNER_COLS:
            oi = i
            break
    if oi is None:
        return None
    vm = re.search(r"VALUES\s*\(([^)]*)\)", tail[m.end():], re.I)
    if vm and vm.group(1).count("?") != len(cols):
        return None
    if not binds_expr:
        return False
    parts = _bind_array_parts(text, binds_expr, pos)
    if parts is None or oi >= len(parts):
        return False
    x = parts[oi]
    if REQUEST_RX.search(x):
        return False
    if SESSION_RX.search(x):
        return True
    names = set(re.findall(r"\$(\w+)", x))
    if not names:
        return None
    return names <= trusted


def _bind_array_literals(text, var, pos):
    """Bracket-aware array literals assigned to $var before pos -> [(start, literal)].

    The previous pattern used [^\\]] and therefore stopped at the FIRST ']', which
    occurs inside the first superglobal subscript. That silently truncated the bind
    array to one element, so whichever superglobal came first decided the verdict.
    """
    out = []
    for m in re.finditer(r"\$" + var + r"\s*=\s*", text):
        if m.start() >= pos:
            continue
        j = m.end()
        while j < len(text) and text[j] in " \t\r\n":
            j += 1
        if j >= len(text):
            continue
        if text[j] == "[":
            lit, _ = _balanced(text, j, "[", "]")
            if lit:
                out.append((m.start(), lit))
        elif text[j:j + 6].lower() == "array(":
            lit, _ = _balanced(text, j + 5, "(", ")")
            if lit:
                out.append((m.start(), lit))
    return out


def _bind_array_parts(text, expr, pos):
    """Ordered bind elements for an inline or variable bind array, or None if unresolvable."""
    if not expr:
        return None
    s = expr.strip()
    if re.fullmatch(r"\$\w+", s):
        lits = _bind_array_literals(text or "", s[1:], pos)
        if not lits:
            return None
        s = lits[-1][1]
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    elif s.lower().startswith("array(") and s.endswith(")"):
        s = s[6:-1]
    return _split_args(s)


def find_signature_config(here):
    """Locate the shipped signature config across repo and installed layouts.

    here is the calling module's __file__, so the search is relative to that
    module rather than to this one. Shared by both detection lanes: two private
    copies of this search previously drifted, leaving the controller lane on its
    base vocabulary in a non-editable install while the SQL lane resolved the
    full config.
    """
    from pathlib import Path
    here = Path(here).resolve()
    for c in (here.parents[1] / "config" / "advisory_signatures.json",
              here.parent / "config" / "advisory_signatures.json",
              Path.cwd() / "config" / "advisory_signatures.json"):
        if c.exists():
            return c
    return None
