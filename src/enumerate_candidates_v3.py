"""R&D write-candidate enumerator v3 (independent of idor_gates.analyze).

High-recall candidate generation:
  - scans PHP string literals, skips comments
  - requires execution context (DB call, or variable assigned then passed to DB call)
  - follows variable-assigned SQL ($sql = "..."; sqlStatement($sql, ...))
  - NO table-prefix gate
  - flags helper/ORM delegation when a file has no direct SQL writes
Precision is handled downstream by labels/ranking, not here.
"""
import sys, re, json, hashlib, bisect
from pathlib import Path
from collections import Counter, defaultdict

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
import build_corpus as BC

DB_FUNC_RX = re.compile(
    r"\b(?:sqlStatement|sqlQuery|sqlInsert|sqlStatementThrowException|sqlQueryThrowException|"
    r"sqlInsertThrowException|sqlStatementNoLog|sqlQueryNoLog|sqlInsertNoLog|"
    r"QueryUtils::sqlStatement|QueryUtils::sqlQuery|QueryUtils::sqlInsert)\s*\(", re.I)
WRITE_RX = re.compile(r"\b(UPDATE|DELETE\s+FROM|INSERT\s+INTO|REPLACE\s+INTO)\s+`?([A-Za-z_][A-Za-z0-9_]*)`?", re.I)
PID_WHERE_RX = re.compile(r"`?(?:pid|patient_id)`?\s*=\s*\?", re.I)
REQUEST_RX = re.compile(r"\$_(GET|POST|REQUEST|COOKIE)\s*\[", re.I)
SESSION_RX = re.compile(r"(\$_SESSION\s*\[|\$session\s*->\s*get\s*\(|->\s*getPid\s*\(|::\s*getPid\s*\(|PatientSessionUtil|SessionUtil|getPid\s*\()", re.I)
ASSIGN_RX = re.compile(r"\$([A-Za-z_]\w*)\s*(\.?)=(?![=>])")
DELEG_RX = re.compile(r"->\s*(save|delete|insert|update|create|default_action_process|action_process|process_form)\s*\(|\bORDataObject\b|\bcreateDocument\s*\(|new\s+C_Form\w+", re.I)
TOKEN_RX = re.compile(r"""("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|//[^\n]*|#[^\n]*|/\*.*?\*/)""", re.S)


def php_literals_and_mask(text):
    masked = list(text)
    literals = []
    for m in TOKEN_RX.finditer(text):
        s = m.group(0); a = m.start(); b = m.end()
        if s.startswith('"') or s.startswith("'"):
            literals.append((a, b, s[1:-1]))
        else:
            for k in range(a, b):
                if text[k] != '\n':
                    masked[k] = ' '
    return ''.join(masked), literals


def skip_string(s, i):
    q = s[i]; i += 1; n = len(s)
    while i < n:
        if s[i] == '\\': i += 2; continue
        if s[i] == q: return i + 1
        i += 1
    return n


def find_matching(s, open_idx, open_ch, close_ch):
    depth = 0; i = open_idx; n = len(s)
    while i < n:
        c = s[i]
        if c in "'\"": i = skip_string(s, i); continue
        if c == open_ch: depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0: return i
        i += 1
    return -1


def find_matching_paren(s, open_idx):
    return find_matching(s, open_idx, '(', ')')


def find_statement_end(s, start):
    depth = 0; i = start; n = len(s)
    while i < n:
        c = s[i]
        if c in "'\"": i = skip_string(s, i); continue
        if c in '([{': depth += 1
        elif c in ')]}':
            if depth == 0: return i
            depth -= 1
        elif c == ';' and depth == 0: return i
        i += 1
    return n


def split_args_spans(s, base):
    spans = []; depth = 0; i = 0; start = 0; n = len(s)
    while i < n:
        c = s[i]
        if c in "'\"": i = skip_string(s, i); continue
        if c in '([{': depth += 1
        elif c in ')]}': depth -= 1
        elif c == ',' and depth == 0:
            spans.append((s[start:i], base + start, base + i)); start = i + 1
        i += 1
    spans.append((s[start:], base + start, base + n))
    return [(t.strip(), a, b) for (t, a, b) in spans if t.strip() != '']


def split_bind_array(s):
    return [t for (t, _, _) in split_args_spans(s, 0)]


def extract_bind_array_from_expr(expr):
    expr = expr.strip()
    if expr.startswith('['):
        close = find_matching(expr, 0, '[', ']')
        if close != -1: return split_bind_array(expr[1:close])
    m = re.match(r'array\s*\(', expr, re.I)
    if m:
        open_idx = m.end() - 1
        close = find_matching_paren(expr, open_idx)
        if close != -1: return split_bind_array(expr[open_idx + 1:close])
    return None


def extract_where(sql):
    wm = re.search(r"\bWHERE\b", sql, re.I)
    if not wm: return ''
    rest = sql[wm.end():]
    stop = re.search(r"\b(ORDER|GROUP|LIMIT|HAVING)\b", rest, re.I)
    if stop: rest = rest[:stop.start()]
    return ' '.join(rest.split())[:200]


def enumerate_file(rel, version, text, scanner_lines):
    masked, literals = php_literals_and_mask(text)
    lit_starts = [l[0] for l in literals]
    lit_ends = [l[1] for l in literals]

    def in_literal(pos):
        i = bisect.bisect_right(lit_starts, pos) - 1
        return i >= 0 and pos < lit_ends[i]

    def line_of(off):
        return text.count('\n', 0, off) + 1

    def literals_in_span(a, b):
        i = bisect.bisect_left(lit_starts, a)
        res = []
        while i < len(literals) and literals[i][0] < b:
            s, e, c = literals[i]
            if s >= a and e <= b: res.append(literals[i])
            i += 1
        return res

    assignments = []
    for m in ASSIGN_RX.finditer(masked):
        if in_literal(m.start()): continue
        rhs_start = m.end()
        rhs_end = find_statement_end(masked, rhs_start)
        lits = literals_in_span(rhs_start, rhs_end)
        sql_text = ''.join(l[2] for l in lits)
        assignments.append({
            'var': m.group(1), 'offset': m.start(), 'line': line_of(m.start()),
            'rhs_start': rhs_start, 'rhs_end': rhs_end, 'sql_text': sql_text, 'op': ('.=' if m.group(2) else '='),
        })
    by_var = defaultdict(list)
    for a in assignments: by_var[a['var']].append(a)

    def resolve_assignment(var, before_offset, sql_only):
        best = None
        for a in by_var.get(var, []):
            if a['offset'] >= before_offset: continue
            if sql_only and not WRITE_RX.search(a['sql_text'] or ''): continue
            if best is None or a['offset'] > best['offset']: best = a
        if best is None:
            return None
        if sql_only:
            acc = best['sql_text']
            for a in sorted(by_var.get(var, []), key=lambda x: x['offset']):
                if a['offset'] <= best['offset']: continue
                if a['offset'] >= before_offset: break
                if a.get('op') == '.=':
                    acc += a['sql_text']
                else:
                    break
            return {**best, 'sql_text': acc}
        return best

    def trace_var_state(var, before_line, depth=0, visited=None):
        if visited is None: visited = set()
        if depth >= 3 or var in visited: return 'unknown'
        visited = visited | {var}
        if not by_var.get(var): return 'session' if var == 'pid' else 'global_unresolved'  # OpenEMR framework session-patient global
        saw_session = False
        for a in by_var.get(var, []):
            if a['line'] > before_line: continue
            rhs = masked[a['rhs_start']:a['rhs_end']]
            if REQUEST_RX.search(rhs): return 'request'
            if SESSION_RX.search(rhs): saw_session = True; continue
            mm = re.match(r"\s*\$([A-Za-z_]\w*)", rhs)
            if mm and mm.group(1) != var:
                st = trace_var_state(mm.group(1), before_line, depth + 1, visited)
                if st == 'request': return 'request'
                if st == 'session': saw_session = True
        return 'session' if saw_session else 'unknown'

    def classify_bind_expr(expr, before_line):
        expr = expr.strip()
        if REQUEST_RX.search(expr): return 'request'
        if SESSION_RX.search(expr): return 'session'
        m = re.match(r"\$([A-Za-z_]\w*)", expr)
        if m: return trace_var_state(m.group(1), before_line)
        return 'unknown'

    def compute_pid_state(sql, binds, before_line):
        wm = re.search(r"\bWHERE\b", sql, re.I)
        if not wm: return 'no_pid_where', ''
        rest = sql[wm.end():]
        pm = PID_WHERE_RX.search(rest)
        if not pm: return 'no_pid_where', ''
        pid_abs = wm.end() + pm.end() - 1
        idx = sql[:pid_abs].count('?')
        if idx >= len(binds): return 'unknown', f'bind_index {idx} >= {len(binds)}'
        expr = binds[idx]
        return classify_bind_expr(expr, before_line), expr

    def compute_key_source(sql, binds, before_line):
        wm = re.search(r"\bWHERE\b", sql, re.I)
        if not wm:
            if re.match(r"\s*(INSERT\s+INTO|REPLACE\s+INTO)\b", sql, re.I):
                KEY_COLS = {'id','pid','patient_id'}; details = []
                set_m = re.search(r"\bSET\b", sql, re.I)
                if set_m:
                    for m in re.finditer(r"`?([A-Za-z_]\w*)`?\s*=\s*\?", sql[set_m.end():]):
                        col = m.group(1).lower()
                        if col in KEY_COLS:
                            idx = sql[:set_m.end()+m.end()-1].count('?')
                            if idx < len(binds):
                                details.append({'column':col,'bind':binds[idx],'source':classify_bind_expr(binds[idx],before_line)})
                else:
                    vm2 = re.search(r"INSERT\s+INTO\s+`?\w+`?\s*\(([^)]+)\)\s*VALUES\s*\(", sql, re.I)
                    if vm2:
                        cols = [c.strip().strip('`').lower() for c in vm2.group(1).split(',')]
                        qp = [mm.start() for mm in re.finditer(r"\?", sql[vm2.end():])]
                        for i,col in enumerate(cols):
                            if col in KEY_COLS and i < len(qp):
                                idx = sql[:vm2.end()+qp[i]].count('?')
                                if idx < len(binds):
                                    details.append({'column':col,'bind':binds[idx],'source':classify_bind_expr(binds[idx],before_line)})
                if details:
                    srcs = [d['source'] for d in details]
                    if 'request' in srcs: return 'request_unscoped', details
                    if 'session' in srcs: return 'session_scoped', details
                    if 'global_unresolved' in srcs: return 'global_unresolved', details
                    return 'no_where', details
            return 'no_where', []
        rest = sql[wm.end():]
        stop = re.search(r"\b(ORDER|GROUP|LIMIT|HAVING)\b", rest, re.I)
        if stop: rest = rest[:stop.start()]
        details = []
        for m in re.finditer(r"`?([A-Za-z_][A-Za-z0-9_]*)`?\s*=\s*\?", rest):
            col = m.group(1).lower()
            q_abs = wm.end() + m.end() - 1
            idx = sql[:q_abs].count('?')
            bind = binds[idx] if idx < len(binds) else None
            src = classify_bind_expr(bind, before_line) if bind else 'unknown'
            details.append({'column': col, 'bind': bind, 'source': src})
        patient_cols = {'pid','patient_id','cpid'}
        patient_sources = [d['source'] for d in details if d['column'] in patient_cols]
        record_sources = [d['source'] for d in details if d['column'] not in patient_cols]
        def worst(sources):
            if not sources: return None
            if 'request' in sources: return 'request'
            if 'global_unresolved' in sources: return 'global_unresolved'
            if 'unknown' in sources: return 'unknown'
            if 'session' in sources: return 'session'
            return sources[0]
        ps = worst(patient_sources)
        rs = worst(record_sources)
        all_sources = patient_sources + record_sources
        if ps == 'session':
            state = 'session_scoped'
        elif 'request' in all_sources:
            state = 'request_unscoped'
        elif rs == 'session':
            state = 'session_bound'
        elif 'global_unresolved' in all_sources:
            state = 'global_unresolved'
        else:
            state = 'unknown'
        return state, details

    OWNERSHIP_GUARD_RX = re.compile(r"BelongsToSessionPatient|belong\w*\s+to\s+the\s+(?:open\s+)?chart|EncounterFormAccess::assert|assertFormBelongs", re.I)
    guard_lines = [line_of(m.start()) for m in OWNERSHIP_GUARD_RX.finditer(masked)]
    candidates = []
    used = set()
    occ = defaultdict(int)

    def emit_sql(sql, execution, line_display, span_start, span_end, sql_assign_line, binds, call_line):
        wm = WRITE_RX.search(sql)
        if not wm: return
        verb = wm.group(1).split()[0].upper(); table = wm.group(2)
        where = extract_where(sql)
        state, evidence = compute_pid_state(sql, binds, call_line)
        try:
            key_state, key_details = compute_key_source(sql, binds, call_line)
        except Exception:
            key_state, key_details = 'unknown', []
        norm = ' '.join(sql.split())
        key = (rel, norm); o = occ[key]; occ[key] += 1
        cid = hashlib.sha256(f"{rel}|{line_display}|{verb}|{table}".encode()).hexdigest()[:16]
        exact = (rel, line_display) in scanner_lines or (
            sql_assign_line is not None and (rel, sql_assign_line) in scanner_lines)
        candidates.append({
            'candidate_id': cid, 'candidate_type': 'sql_write', 'file': rel, 'version': version,
            'line_display': line_display, 'statement_span': [span_start, span_end],
            'execution': execution, 'verb': verb, 'table': table,
            'where_clause': where, 'binds': binds, 'bind_count': len(binds),
            'pid_provenance_state': state, 'provenance_evidence': evidence,
            'key_source_state': key_state, 'where_key_details': key_details,
            'ownership_guard_before': any(gl < line_display for gl in guard_lines),
            'sql_assignment_line': sql_assign_line,
            'sql_snippet': norm[:200],
            'scanner_emitted_exact_line': exact,
        })

    for m in DB_FUNC_RX.finditer(masked):
        if in_literal(m.start()): continue
        open_idx = m.end() - 1
        close_idx = find_matching_paren(masked, open_idx)
        if close_idx == -1: continue
        args = split_args_spans(masked[open_idx + 1:close_idx], open_idx + 1)
        if not args: continue
        first_text, first_start, first_end = args[0]
        lits = literals_in_span(first_start, first_end)
        sql_assign_line = None
        if lits:
            sql = ''.join(l[2] for l in lits); execution = 'inline_call'
        else:
            vm = re.fullmatch(r"\$([A-Za-z_]\w*)", first_text.strip())
            if not vm: continue
            a = resolve_assignment(vm.group(1), m.start(), True)
            if not a or not a['sql_text']: continue
            sql = a['sql_text']; execution = 'variable_call'
            sql_assign_line = a['line']; used.add(a['offset'])
        if not WRITE_RX.search(sql): continue
        binds = []
        if len(args) >= 2:
            second_text = args[1][0]
            arr = extract_bind_array_from_expr(second_text)
            if arr is None:
                vm2 = re.fullmatch(r"\$([A-Za-z_]\w*)", second_text.strip())
                if vm2:
                    a2 = resolve_assignment(vm2.group(1), m.start(), False)
                    if a2:
                        arr = extract_bind_array_from_expr(masked[a2['rhs_start']:a2['rhs_end']])
            if arr: binds = arr
        call_line = line_of(m.start()); end_line = line_of(close_idx)
        span_start = call_line if sql_assign_line is None else min(call_line, sql_assign_line)
        emit_sql(sql, execution, call_line, span_start, end_line, sql_assign_line, binds, call_line)

    for a in assignments:
        if a['offset'] in used: continue
        if DB_FUNC_RX.search(masked[a['rhs_start']:a['rhs_end']]): continue
        sql = a['sql_text']
        if not sql or not WRITE_RX.search(sql): continue
        ln = a['line']; end_ln = line_of(a['rhs_end'])
        emit_sql(sql, 'assignment_only', ln, ln, end_ln, None, [], ln)

    uniq = {}
    for c in candidates:
        k = (c['file'], c['line_display'], c.get('sql_snippet', ''))
        if k not in uniq:
            uniq[k] = c
        elif uniq[k]['execution'] == 'assignment_only' and c['execution'] != 'assignment_only':
            uniq[k] = c
    candidates = list(uniq.values())

    deleg_hits = []
    for m in DELEG_RX.finditer(masked):
        if in_literal(m.start()): continue
        deleg_hits.append(line_of(m.start()))
    sql_count = sum(1 for c in candidates if c['candidate_type'] == 'sql_write')
    if deleg_hits and sql_count == 0:
        ln = deleg_hits[0]
        cid = hashlib.sha256(f"{version}|{rel}|delegated|{ln}".encode()).hexdigest()[:16]
        candidates.append({
            'candidate_id': cid, 'candidate_type': 'delegated', 'file': rel, 'version': version,
            'line_display': ln, 'statement_span': [ln, ln], 'execution': 'delegated',
            'verb': 'DELEGATED', 'table': None, 'where_clause': '', 'binds': [], 'bind_count': 0,
            'pid_provenance_state': 'unknown', 'provenance_evidence': 'helper/ORM delegation; SQL lives elsewhere',
            'sql_assignment_line': None, 'sql_snippet': '', 'scanner_emitted_exact_line': (rel, ln) in scanner_lines,
        })
    stats = {'file': rel, 'sql_writes': sql_count, 'delegation_hits': len(deleg_hits)}
    return candidates, stats


def load_scanner_lines():
    files = set(); lines = set()
    out_dir = REPO / "output"
    if out_dir.exists():
        for f in out_dir.glob("*.json"):
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                leads = data.get("leads", []) if isinstance(data, dict) else data
                if not isinstance(leads, list): continue
                for lead in leads:
                    if not isinstance(lead, dict): continue
                    rel = lead.get("file", "")
                    if not rel: continue
                    files.add(rel)
                    ln = BC._lead_line(lead)
                    if ln: lines.add((rel, ln))
            except Exception:
                pass
    return files, lines


def main():
    scanner_files, scanner_lines = load_scanner_lines()
    targets = set()
    lp = REPO / "data" / "adjudicated" / "labels.jsonl"
    if lp.exists():
        for line in lp.read_text(encoding="utf-8").splitlines():
            if line.strip():
                targets.add(json.loads(line)["file"])
    # --- expansion: IDOR-rich surface beyond the pilot (forms/billing/patient_file) ---
    EXPAND_GLOBS = [
        "interface/forms/*/save.php",
        "interface/forms/*/new.php",
        "interface/billing/*.php",
        "interface/patient_file/*.php",
        "interface/patient_file/summary/*.php",
        "interface/patient_file/transaction/*.php",
    ]
    _rev_root = Path(BC.OPENEMR_REVISIONS) / BC.DEFAULT_OPENEMR_VERSION
    for _g in EXPAND_GLOBS:
        for _p in _rev_root.glob(_g):
            targets.add(_p.relative_to(_rev_root).as_posix())
    EXPAND_FILES = [
        "interface/main/messages/save.php",
        "interface/main/messages/messages.php",
        "library/pnotes.inc.php",
        "interface/billing/era_payments.php",
        "controllers/C_Document.class.php",
        "library/classes/Document.class.php",
        "library/patient.inc.php",
        "interface/patient_file/summary/create_portallogin.php",
        "interface/patient_file/encounter/encounter_top.php",
        "interface/forms/eye_mag/view.php",
        "portal/portal_payment.php",
        "portal/patient/libs/Controller/OnsiteDocumentController.php",
    ]
    for _f in EXPAND_FILES:
        if (_rev_root / _f).exists():
            targets.add(_f)
    targets = sorted(targets)

    all_cands = []; all_stats = []; missing = []
    for rel in targets:
        text = BC.resolve_source_text(rel, BC.DEFAULT_OPENEMR_VERSION)
        if not text:
            missing.append(rel); continue
        cands, stats = enumerate_file(rel, BC.DEFAULT_OPENEMR_VERSION, text, scanner_lines)
        all_cands.extend(cands); all_stats.append(stats)

    out_path = REPO / "data" / "candidates_v3.jsonl"
    with open(out_path, "w", encoding="utf-8") as fh:
        for c in all_cands:
            fh.write(json.dumps(c) + "\n")

    sql_cands = [c for c in all_cands if c['candidate_type'] == 'sql_write']
    print(f"Wrote {len(all_cands)} candidates ({len(sql_cands)} sql_write) from {len(all_stats)} files to {out_path}")
    if missing: print("Missing source:", missing)
    print("By execution:", dict(Counter(c['execution'] for c in sql_cands)))
    print("By verb:", dict(Counter(c['verb'] for c in sql_cands)))
    print("By pid state:", dict(Counter(c['pid_provenance_state'] for c in sql_cands)))
    print("Exact scanner-line emitted:", dict(Counter(c['scanner_emitted_exact_line'] for c in sql_cands)))

    print("\nZero-SQL-write files:")
    for s in all_stats:
        if s['sql_writes'] == 0:
            print(f"  {s['file']} (delegation_hits={s['delegation_hits']})")

    v2_path = REPO / "data" / "candidates_v2.jsonl"
    if v2_path.exists():
        v2 = [json.loads(l) for l in v2_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        v2_by_file = Counter(c['file'] for c in v2)
        v3_by_file = Counter(s['file'] for s in all_stats if s['sql_writes'] > 0)
        newly = [f for f in v3_by_file if v2_by_file.get(f, 0) == 0]
        print(f"\nv2 total={len(v2)}  v3 sql_write total={len(sql_cands)}")
        print("Files newly covered vs v2:", newly)

    print("\n=== DIAGNOSTIC FILES ===")
    diag = [
        "interface/patient_file/rules/patient_data.php",
        "interface/forms/LBF/new.php",
    ]
    for dt in diag:
        print(f"\n--- {dt} ---")
        for c in sorted([x for x in all_cands if x['file'] == dt], key=lambda x: x['line_display']):
            print(f"  L{c['line_display']:4d} {c['verb']:8s} {str(c['table']):26s} exec={c['execution']:16s} "
                  f"pid={c['pid_provenance_state']:12s} exact={c['scanner_emitted_exact_line']} | WHERE: {c['where_clause'][:55]}")


if __name__ == "__main__":
    main()