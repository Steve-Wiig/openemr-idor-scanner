"""Lead output schema 2.0: named write objects and stable statement IDs.

Schema 1.0 emitted positional tuples [table, line, bind_source, bind_vars, where];
adding any field would break consumers, and line numbers made baselines fragile.
Schema 2.0 emits named objects. `line` is display-only. Each write carries an `id`
derived from (file, table, verb, whitespace-normalised WHERE, occurrence ordinal),
so it survives line-number drift between revisions. The ordinal disambiguates
repeated identical statements within a file and is stable as long as statement
order is unchanged. WHERE is the detector's truncated fragment (80 chars); two
statements differing only beyond that truncation share a base key and are
separated by the ordinal.

`where_truncated` marks a WHERE fragment that is known incomplete (SQL
assembled with .= appends, or extraction capped). It is metadata only: it
takes no part in the statement ID, so identity is unchanged by it.

This module converts; it does not select. Any per-lead cap on the number of
reported writes is applied by the caller before conversion and is preserved.
"""
import hashlib
import re

SCHEMA_VERSION = "2.0"


def _norm_where(where):
    return re.sub(r"\s+", "", where or "").lower()


def statement_id(file, table, verb, where, ordinal=0):
    key = "|".join([file, table, (verb or "").upper(), _norm_where(where), str(ordinal)])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def write_objects(file, writes):
    """Convert analyze() write tuples (5- or 6-element) to named objects with IDs."""
    seen = {}
    out = []
    for w in writes:
        table, line, bind_source, bind_vars, where = w[:5]
        verb = w[5] if len(w) > 5 else ""
        base = (table, (verb or "").upper(), _norm_where(where))
        ordinal = seen.get(base, 0)
        seen[base] = ordinal + 1
        out.append({
            "id": statement_id(file, table, verb, where, ordinal),
            "table": table,
            "line": line,
            "verb": verb,
            "bind_source": bind_source,
            "bind_vars": list(bind_vars),
            "where": where,
            "where_truncated": bool(w[6]) if len(w) > 6 else False,
        })
    return out


def lead_id(file, method, writes=(), chain=()):
    parts = [w["id"] for w in writes] if writes else [str(c) for c in chain]
    key = "|".join([file, method] + sorted(parts))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def baseline_new_leads(base, res):
    """Leads in `res` that are new relative to a schema-2.0 baseline.

    Identity is the statement ID, so line-number drift is a no-op. A lead that
    gains one previously unseen write counts as new even if the file was already
    a lead. Controller-lane leads carry no statement IDs, so they compare on
    (file, method). A schema-1.0 baseline is rejected: it has no verb, so its
    statement IDs cannot be recomputed.
    """
    if base.get("schema_version") != "2.0":
        raise ValueError("baseline schema_version must be 2.0, got %r" % base.get("schema_version"))
    old_w = {w["id"] for l in base.get("leads", []) for w in l.get("unguarded", [])}
    old_c = {(l.get("file"), l.get("method")) for l in base.get("leads", [])
             if l.get("method") == "controller"}
    out = []
    for l in res.get("leads", []):
        if l.get("method") == "controller":
            if (l.get("file"), "controller") not in old_c:
                out.append(l)
        elif any(w["id"] not in old_w for w in l.get("unguarded", [])):
            out.append(l)
    return out


SARIF_VERSION = "2.1.0"
_RULES = [
    {"id": "openemr-idor/unscoped-write",
     "name": "UnscopedCrossPatientWrite",
     "shortDescription": {"text": "Write whose identifying key is not bound to a trusted identifier"},
     "fullDescription": {"text": "Candidate cross-patient write. Requires human adjudication; "
                                 "caller-side guards and design intent are not resolved."},
     "defaultConfiguration": {"level": "warning"}},
    {"id": "openemr-idor/controller-chain",
     "name": "ControllerResolvedWrite",
     "shortDescription": {"text": "Handler resolves to a class-method write without a recognised ownership guard"},
     "defaultConfiguration": {"level": "warning"}},
]


def sarif_report(res, tool_version=""):
    """SARIF 2.1.0. Results are level=warning: these are candidates, not findings.

    partialFingerprints carries the statement ID so a code-scanning UI can track a
    result across line-number drift.
    """
    results = []
    for l in res.get("leads", []):
        props = {"known": l.get("known", False), "method": l.get("method", "")}
        if l.get("method") == "controller":
            results.append({
                "ruleId": "openemr-idor/controller-chain",
                "level": "warning",
                "message": {"text": "Controller-resolved write without a recognised ownership guard in %s" % l["file"]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": l["file"]},
                                                    "region": {"startLine": 1}}}],
                "partialFingerprints": {"leadId/v1": l.get("lead_id", "")},
                "properties": dict(props, chain=[str(c) for c in l.get("chain", [])]),
            })
            continue
        for w in l.get("unguarded", []):
            results.append({
                "ruleId": "openemr-idor/unscoped-write",
                "level": "warning",
                "message": {"text": "%s on %s at line %s: identifying key not bound to a trusted identifier (WHERE: %s)"
                                    % (w.get("verb") or "write", w["table"], w["line"], w.get("where") or "none recognised")},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": l["file"]},
                                                    "region": {"startLine": max(1, int(w["line"]))}}}],
                "partialFingerprints": {"statementId/v1": w["id"]},
                "properties": dict(props, table=w["table"], verb=w.get("verb", ""),
                                   bindSource=w.get("bind_source", ""), where=w.get("where", "")),
            })
    driver = {"name": "openemr-idor-scanner",
              "informationUri": "https://github.com/Steve-Wiig/openemr-idor-scanner",
              "rules": _RULES}
    if tool_version:
        driver["version"] = tool_version
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": SARIF_VERSION,
            "runs": [{"tool": {"driver": driver}, "results": results}]}
