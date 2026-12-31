"""Feature extraction for IDOR lead scoring.

Regex-only by default. The AST layer is an explicit stub for this phase.
Added: f_where_pid_session_bound - provenance tracing for WHERE pid constraints.
"""
from __future__ import annotations

import re
from typing import Any, Dict

WRITE_RX = re.compile(r"\b(?:UPDATE|DELETE\s+FROM|INSERT\s+INTO|REPLACE\s+INTO)\s+`?(\w+)`?", re.I)
QUESTION_RX = re.compile(r"\?")
WHERE_RX = re.compile(r"\bWHERE\b", re.I)
PID_KEY_RX = re.compile(r"\b(?:pid|patient_id|therapy_group_id|group_id|encounter)\b", re.I)
GUARD_CALL_RX = re.compile(r"EncounterFormAccess::assertFormBelongsToSessionPatient\s*\(")
ACL_RX = re.compile(r"\b(?:aclCheckCore|AclMain)\b")
ADMIN_PATH_RX = re.compile(r"(?:/super/|/admin/|admin_gate|is_admin)", re.I)

# Provenance tracing patterns
SESSION_RX = re.compile(
    r"(\$_SESSION\s*\[|\$session\s*->\s*get\s*\(|->\s*getPid\s*\(|::\s*getPid\s*\("
    r"|PatientSessionUtil|SessionUtil|getPid\s*\(|\bsession\b\s*->\s*get\s*\(\s*['\"]pid)",
    re.I
)
# Request-source vocabulary is imported from the scanner gate so the feature
# module cannot drift behind it (a local superglobals-only copy previously read
# request-object overwrites of a session pid as still trusted).
from idor_gates import REQUEST_RX
PID_WHERE_RX = re.compile(r"`?(pid|patient_id)`?\s*=\s*\?", re.I)


def _write_info(source_text: str, line: int):
    """Find the write closest to line. Returns (verb, table, sql_tail, bind_count)."""
    best = None
    for m in WRITE_RX.finditer(source_text):
        m_line = source_text.count("\n", 0, m.start()) + 1
        dist = abs(m_line - line)
        if best is None or dist < best[0]:
            best = (dist, m)
    if best is None:
        return "", "", "", 0
    _, m = best
    verb = m.group(0).split()[0].upper()
    tail = source_text[m.end():]
    semi = tail.find(";")
    tail = tail[:semi] if semi > 0 else tail[:1200]
    bind_count = len(QUESTION_RX.findall(tail))
    return verb, m.group(1), tail, bind_count


def _where_clause(sql_tail: str) -> str:
    wm = WHERE_RX.search(sql_tail)
    if not wm:
        return ""
    return sql_tail[wm.end(): wm.end() + 400]


def _split_bind_array(s: str):
    """Split a PHP array literal into elements, respecting brackets and strings."""
    elems = []
    depth = 0
    cur = ''
    instr = None
    for ch in s:
        if instr:
            cur += ch
            if ch == instr:
                instr = None
            continue
        if ch in ('"', "'"):
            instr = ch
            cur += ch
        elif ch in '([{':
            depth += 1
            cur += ch
        elif ch in ')]}':
            depth -= 1
            cur += ch
        elif ch == ',' and depth == 0:
            elems.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        elems.append(cur.strip())
    return [e for e in elems if e]


def _find_bind_array_after(stmt: str, pos: int):
    """Find the first PHP array literal [...] containing $ after pos."""
    i = stmt.find('[', pos)
    while i != -1 and i < len(stmt):
        depth = 0
        j = i
        instr = None
        while j < len(stmt):
            ch = stmt[j]
            if instr:
                if ch == instr:
                    instr = None
            elif ch in ('"', "'"):
                instr = ch
            elif ch == '[':
                depth += 1
            elif ch == ']':
                depth -= 1
                if depth == 0:
                    break
            j += 1
        arr = stmt[i + 1:j]
        if '$' in arr:
            return arr
        i = stmt.find('[', j + 1)
    return None


def _where_pid_session_bound(source_text, line):
    """Conservative pid-provenance feature.

    Returns 1 only when the pid placeholder in the WHERE clause traces to a
    session source AND no request source is visible in the trace. Any request
    hit forces 0 (prefer false-negative over false-positive).
    """
    try:
        lines_all = source_text.splitlines()
        if line <= 0 or line > len(lines_all):
            return 0
        window = lines_all[line - 1: line + 12]
        wtext = "\n".join(window)
        vm = WRITE_RX.search(wtext)
        if not vm:
            return 0
        pm = PID_WHERE_RX.search(wtext, vm.start())
        if not pm:
            return 0
        pid_q_pos = pm.end() - 1
        bind_index = wtext[vm.start():pid_q_pos].count("?")
        arr = _find_bind_array_after(wtext, pid_q_pos)
        if arr is None:
            return 0
        binds = _split_bind_array(arr)
        if bind_index >= len(binds):
            return 0
        pid_bind = binds[bind_index]
        return _classify_pid_bind_conservative(pid_bind, source_text, line)
    except Exception:
        return 0


def _classify_pid_bind_conservative(pid_bind, text, write_line):
    """Trace the pid bind value; any request source before the write forces 0."""
    pid_bind = pid_bind.strip()
    if REQUEST_RX.search(pid_bind):
        return 0
    if SESSION_RX.search(pid_bind):
        return 1
    m = re.match(r"\$(\w+)", pid_bind)
    if not m:
        return 0
    var = m.group(1)
    assign_rx = re.compile(r"\$" + re.escape(var) + r"\b\s*=(?![=>])\s*([^;]+)")
    saw_session = False
    for am in assign_rx.finditer(text):
        aln = text.count("\n", 0, am.start()) + 1
        if aln > write_line:
            continue
        rhs = am.group(1).strip()
        if REQUEST_RX.search(rhs):
            return 0
        if SESSION_RX.search(rhs):
            saw_session = True
        vm2 = re.match(r"\$(\w+)", rhs)
        if vm2:
            inner = vm2.group(1)
            inner_rx = re.compile(r"\$" + re.escape(inner) + r"\b\s*=(?![=>])\s*([^;]+)")
            for im in inner_rx.finditer(text):
                iln = text.count("\n", 0, im.start()) + 1
                if iln > write_line:
                    continue
                irhs = im.group(1).strip()
                if REQUEST_RX.search(irhs):
                    return 0
                if SESSION_RX.search(irhs):
                    saw_session = True
    return 1 if saw_session else 0


def extract_features(lead: dict, source_text: str, use_ast: bool = False) -> dict:
    """Flat feature dict for one scanner lead."""
    feats: Dict[str, Any] = {}

    line = int(lead.get("line", 0))
    if line == 0 and lead.get("unguarded"):
        line = lead["unguarded"][0]["line"]
    if line == 0 and lead.get("chain"):
        line = lead["chain"][0].get("line", 0)

    verb, _table, sql_tail, bind_count = _write_info(source_text, line)
    where = _where_clause(sql_tail)

    feats["f_verb_update"] = 1 if verb == "UPDATE" else 0
    feats["f_verb_delete"] = 1 if verb == "DELETE" else 0
    feats["f_verb_insert"] = 1 if verb == "INSERT" else 0
    feats["f_verb_replace"] = 1 if verb == "REPLACE" else 0
    feats["f_bind_count"] = int(bind_count)
    feats["f_has_guard_call"] = 1 if GUARD_CALL_RX.search(source_text) else 0
    feats["f_has_acl_check"] = 1 if ACL_RX.search(source_text) else 0
    feats["f_is_admin_path"] = 1 if ADMIN_PATH_RX.search(lead.get("file", "")) else 0

    feats["f_where_has_pid"] = 1 if PID_KEY_RX.search(where) else 0
    feats["f_insert_no_where"] = 1 if (verb == "INSERT" and not WHERE_RX.search(sql_tail)) else 0

    # NEW: provenance-aware WHERE-pid-scoping detection
    feats["f_where_pid_session_bound"] = _where_pid_session_bound(source_text, line)

    if use_ast:
        ast_feats = _ast_features_stub(source_text, line)
    else:
        ast_feats = {
            "f_ast_guard_dominates": 0,
            "f_ast_guard_relevant": 0,
            "f_ast_guard_distance": 0,
        }
    feats.update(ast_feats)

    return feats


def _ast_features_stub(source_text: str, line: int) -> dict:
    """Explicit stub: AST features not yet implemented for this phase."""
    return {
        "f_ast_guard_dominates": 0,
        "f_ast_guard_relevant": 0,
        "f_ast_guard_distance": 0,
    }
