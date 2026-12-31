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
        })
    return out


def lead_id(file, method, writes=(), chain=()):
    parts = [w["id"] for w in writes] if writes else [str(c) for c in chain]
    key = "|".join([file, method] + sorted(parts))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
