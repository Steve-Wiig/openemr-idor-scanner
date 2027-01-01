"""Differential IDOR detector v2: provenance gate + corpus suppression."""
import argparse, json, re, sys, time
from pathlib import Path
from dataclasses import dataclass
from functools import lru_cache
import idor_gates as G
import idor_controllers as C
from lead_schema import write_objects, lead_id, baseline_new_leads, sarif_report
_BASE_PREFIXES = ["form_", "therapy_groups_", "patient_data", "insurance_data", "employer_data"]
REACH_RX = re.compile(r"(?:require_once|require|include_once|include)[^;]*globals\.php", re.I)
_BASE_PARAMS = ["id","form_id","formid","pid","patient_id","encounter","group_id","invoice_id","noteid","trans_id"]
PATH_RX = re.compile(r"(?:interface|library|portal|src|htdocs|app|modules)/[^\s)`\x27\x22]+\.php")
SKIP = {"vendor", "node_modules", "tests", ".git"}
def advisory_paths(advs):
    out = set()
    for a in advs:
        for p in PATH_RX.findall(a.get("description") or ""):
            out.add(p.rstrip(".,;:"))
    return out
def verdict(content, config=None):
    """config is optional so the documented one-argument form keeps working."""
    cfg = config if config is not None else _default_config()
    if not REACH_RX.search(content): return {"reach": False}
    if not cfg.param_rx.search(G.strip_comments(content)): return {"reach": True, "param": False}
    a = G.analyze(content, cfg.prefixes)
    owned = bool(a["unguarded_writes"])
    return {"reach": True, "param": True, "owned": owned, "detail": a}
def is_known(rel, known):
    """Exact path match, or suffix match against a multi-component corpus path.

    A bare filename is not accepted as a suffix pattern: it would match any
    directory holding that name. Suffix matching is still ambiguous when two
    directories share a trailing path; the published advisory corpus stores full
    repo-relative paths (no bare filenames), so this is a guard rather than a
    change to current classification.
    """
    if rel in known:
        return True
    return any("/" in k and rel.endswith("/" + k) for k in known)
def scan(target, known, config=None):
    cfg = config if config is not None else _default_config()
    files = sorted([p for p in target.rglob("*.php") if not (set(p.relative_to(target).parts[:-1]) & SKIP)], key=str)
    idx = C.build_index(target)
    print("scanning", len(files), "files", flush=True)
    leads, t0 = {}, time.time()
    read_errors = []
    # Coverage denominators: what the gates let through, and how much of the write
    # surface was therefore never analysed. Additive reporting only - no detection
    # decision below reads these counters.
    gates = {"files_reach_pass": 0, "files_param_pass": 0}
    writes = {"seen": 0, "in_reach_files": 0, "outside_reach": 0,
              "in_analyzed_files": 0, "dynamic_table": 0,
              "guarded": 0, "unguarded": 0, "where_truncated": 0}
    for _i, f in enumerate(files):
        if _i % 500 == 0: print("  %d/%d files" % (_i, len(files)), flush=True)
        rel = str(f.relative_to(target)).replace("\\", "/")
        try: c = f.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            read_errors.append({"file": rel, "error": type(e).__name__})
            continue
        _ws = len(G.WRITE_RX.findall(c))
        writes["seen"] += _ws
        writes["dynamic_table"] += len(G.DYNAMIC_WRITE_RX.findall(c))
        v = verdict(c, cfg)
        if v.get("reach"):
            gates["files_reach_pass"] += 1
            writes["in_reach_files"] += _ws
        else:
            writes["outside_reach"] += _ws
        if v.get("param"):
            gates["files_param_pass"] += 1
            writes["in_analyzed_files"] += _ws
            _d = v["detail"]
            _all = list(_d["guarded_writes"]) + list(_d["unguarded_writes"])
            writes["guarded"] += len(_d["guarded_writes"])
            writes["unguarded"] += len(_d["unguarded_writes"])
            writes["where_truncated"] += sum(1 for _x in _all if len(_x) > 6 and _x[6])
        if v.get("owned"):
            # Complete sink data: a display cap here would hide new writes from the
            # baseline gate and from SARIF. Console previews are capped instead.
            _w = write_objects(rel, v["detail"]["unguarded_writes"])
            _lead = {"file": rel, "known": is_known(rel, known), "method": "regex", "unguarded": _w, "lead_id": lead_id(rel, "regex", writes=_w)}
            # An include-side guard is file-level evidence, not proof about THIS write:
            # it may check another identifier, sit after the write, or protect only one
            # of several writes. Fail closed - keep the lead and record the guard as
            # unresolved context instead of silently clearing the file.
            if G.resolve_include_guard(c, f, target):
                _lead["include_guard_unresolved"] = True
            leads[rel] = _lead
        else:
            ch = C.analyze_handler(c, f, target, idx)
            if ch:
                leads[rel] = {"file": rel, "known": is_known(rel, known), "method": "controller", "chain": ch, "lead_id": lead_id(rel, "controller", chain=ch)}
    print("phase1 leads", len(leads), "%.1fs" % (time.time() - t0), flush=True)
    out = sorted(leads.values(), key=lambda x: (not x["known"], x["file"]))
    # Merge controller-index read failures into the same accounting so the
    # existing --fail-on-read-errors gate covers them. Dedup by file: a file
    # unreadable in the primary pass is also unreadable during indexing.
    _seen = {e["file"] for e in read_errors}
    for _ap, _err in C.read_errors().items():
        _rel = str(Path(_ap).relative_to(target)).replace("\\", "/")
        if _rel not in _seen:
            read_errors.append({"file": _rel, "error": _err}); _seen.add(_rel)
    stats = {"files_considered": len(files), "files_scanned": len(files) - len(read_errors),
             "read_errors": read_errors, "gates": gates, "writes": writes}
    return {"leads": out, "novel": [l for l in out if not l["known"]], "known": [l for l in out if l["known"]], "stats": stats}
def _find_signature_config():
    """Locate the shipped signature config across repo and installed layouts.

    Delegates to the shared locator so both lanes resolve the same file by the
    same rules; the search order is unchanged.
    """
    return G.find_signature_config(Path(__file__))


MISSING_CONFIG_WARNING = (
    "WARNING: shipped signature config not found; only base table prefixes and base "
    "parameter keys apply. Install editable (pip install -e .) or pass --signatures. "
    "Lead counts will differ from the published matrix.")


@dataclass(frozen=True)
class Config:
    """Detection vocabulary. Built by load_config(); never mutated in place."""
    prefixes: list
    param_rx: object
    param_count: int
    source: object
    found: bool


def load_config(path=None):
    """Resolve table prefixes and the parameter regex. No printing, no globals.

    path=None resolves the shipped config across repo and installed layouts; an
    explicit path is used as given. Prefix ordering and regex construction are
    unchanged, including the length-descending parameter sort in the fallback
    path where no shipped config is found.

    Note: that sort draws from a set, so alternatives of equal length are ordered
    by per-process hash seed. The compiled pattern is therefore not byte-stable
    across runs. This is pre-existing and left untouched here.
    """
    if path is not None:
        import signatures
        sig = json.loads(Path(path).read_text(encoding="utf-8"))
        prefixes, param_rx = signatures.build(sig)
        return Config(prefixes, param_rx,
                      len(set(_BASE_PARAMS + sig.get("params", []))), Path(path), True)
    p = _find_signature_config()
    if p is None:
        all_p = sorted(set(_BASE_PARAMS), key=len, reverse=True)
        return Config(list(_BASE_PREFIXES), G.param_rx(all_p), len(all_p), None, False)
    sig = json.loads(p.read_text(encoding="utf-8"))
    prefixes = _BASE_PREFIXES + [t for t in sig["tables"] if t not in _BASE_PREFIXES]
    all_p = sorted(set(_BASE_PARAMS + sig["params"]), key=len, reverse=True)
    return Config(prefixes, G.param_rx(all_p), len(all_p), p, True)


@lru_cache(maxsize=1)
def _default_config():
    return load_config()


def __getattr__(name):
    """PREFIXES / PARAM_RX resolve on first access, so importing this module is silent.

    Kept as module attributes because callers read scan.PREFIXES; deleting them
    would break those callers, and leaving them as the base vocabulary would
    silently narrow detection.
    """
    if name in ("PREFIXES", "PARAM_RX"):
        cfg = _default_config()
        return cfg.prefixes if name == "PREFIXES" else cfg.param_rx
    raise AttributeError("module %r has no attribute %r" % (__name__, name))

def dir_path(p):
    path = Path(p)
    if not path.exists():
        raise argparse.ArgumentTypeError("target not found: " + p)
    if not path.is_dir():
        raise argparse.ArgumentTypeError("target is not a directory: " + p)
    return path

def json_file(p):
    path = Path(p)
    if not path.exists():
        raise argparse.ArgumentTypeError("file not found: " + p)
    try:
        json.loads(path.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise argparse.ArgumentTypeError("not valid JSON (" + p + "): " + str(e))
    return path

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, type=dir_path)
    ap.add_argument("--advisories", required=True, type=json_file)
    ap.add_argument("--known-vulns", type=json_file)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--signatures", type=json_file, default=None)
    ap.add_argument("--baseline", type=json_file, default=None,
                    help="Prior leads JSON (schema 2.0); exit 1 only on NEW leads")
    ap.add_argument("--fail-on-leads", action="store_true",
                    help="Exit 1 if any lead is present (default: exit 0 on a completed scan)")
    ap.add_argument("--sarif", type=Path, default=None,
                    help="Also write SARIF 2.1.0 (results are level=warning: candidates)")
    ap.add_argument("--fail-on-read-errors", action="store_true",
                    help="Exit 3 if any file could not be read (stats.read_errors nonempty)")
    a = ap.parse_args()
    cfg = load_config(a.signatures)
    if a.signatures is None and not cfg.found:
        print(MISSING_CONFIG_WARNING, file=sys.stderr)
    print("derived targets:", len(cfg.prefixes), "params:", cfg.param_count)
    if not a.target.exists():
        print("ERROR target not found", a.target, file=sys.stderr); sys.exit(2)
    raw = json.loads(a.advisories.read_text(encoding="utf-8-sig"))
    advs = []
    if isinstance(raw, dict): advs = raw.get("advisories", [])
    elif isinstance(raw, list):
        for it in raw:
            if isinstance(it, list): advs.extend(it)
            elif isinstance(it, dict): advs.append(it)
    known = advisory_paths(advs)
    if a.known_vulns and a.known_vulns.exists():
        known |= set(json.loads(a.known_vulns.read_text(encoding="utf-8-sig")))
    print("advisories", len(advs), "corpus paths", len(known), flush=True)
    res = scan(a.target, known, cfg)
    new_leads = None
    if a.baseline:
        try:
            new_leads = baseline_new_leads(json.loads(a.baseline.read_text(encoding="utf-8-sig")), res)
        except ValueError as e:
            print("ERROR", e, file=sys.stderr); sys.exit(2)
        res["baseline"] = {"new_count": len(new_leads), "new_files": [l["file"] for l in new_leads]}
    a.output.parent.mkdir(parents=True, exist_ok=True)
    res["schema_version"] = "2.0"
    a.output.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print("leads", len(res["leads"]), "novel", len(res["novel"]), "known", len(res["known"]))
    _re = res.get("stats", {}).get("read_errors", [])
    if _re:
        print("WARNING: %d file(s) could not be read and were NOT scanned (stats.read_errors):" % len(_re), file=sys.stderr)
        for e in _re[:20]: print("  UNREADABLE", e["file"], e["error"], file=sys.stderr)
    for l in res["novel"][:25]: print("  NOVEL", l["file"], l["method"])
    if a.sarif:
        a.sarif.parent.mkdir(parents=True, exist_ok=True)
        a.sarif.write_text(json.dumps(sarif_report(res), indent=2), encoding="utf-8")
        print("sarif ->", a.sarif)
    # Gate precedence: --baseline wins over --fail-on-leads when both are given.
    if new_leads is not None:
        if new_leads:
            print("GATE: %d new lead(s) vs baseline" % len(new_leads), file=sys.stderr)
            for l in new_leads[:25]: print("  NEW", l["file"], l["method"], file=sys.stderr)
            sys.exit(1)
        print("baseline: no new leads")
    elif a.fail_on_leads and res["leads"]:
        print("GATE: %d lead(s) present (--fail-on-leads)" % len(res["leads"]), file=sys.stderr)
        sys.exit(1)
    # Checked last: reached only when no lead gate already exited 1 or 2, so a
    # checkout with unreadable files cannot pass CI silently.
    if a.fail_on_read_errors and _re:
        print("GATE: %d unreadable file(s) (--fail-on-read-errors)" % len(_re), file=sys.stderr)
        sys.exit(3)
if __name__ == "__main__":
    main()
