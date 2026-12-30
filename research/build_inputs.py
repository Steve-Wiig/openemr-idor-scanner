"""Derive the temporal harness's schema and ownership inputs from a public checkout.

Both inputs the harness needs are mechanical, not curated:

- schema: every table named by CREATE TABLE or ALTER TABLE ... ADD across the
  checkout's .sql files.
- ownership: for each table, the subset of validate_temporal.OWNKEY columns it
  declares. OWNKEY is imported from the harness so the two cannot drift.

Measured: inputs rebuilt from a pinned public tag produce the same signatures,
lead counts and per-file label lists as the author's install-derived inputs (see
docs/REPRODUCIBILITY.md). The rebuilt inputs are larger (more tables), but the
schema only filters tables mined from advisory text, so the result is unchanged.

Usage:
  python research/build_inputs.py --checkout /path/to/openemr \
      --schema-out tables.txt --ownership-out ownership.tsv
"""
import argparse, hashlib, re, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate_temporal as V

COL_QUOTED = re.compile(r"(?m)^\s*`(\w+)`\s+\w")
COL_BARE = re.compile(
    r"(?m)^\s*(\w+)\s+(?:int|integer|varchar|char|text|tinyint|smallint|bigint|"
    r"decimal|float|double|blob|longtext|mediumtext|enum|datetime|date|timestamp|"
    r"time|year|bit|json)\b", re.I)
ALTER_ADD = re.compile(r"(?is)ALTER\s+TABLE\s+`?(\w+)`?\s+ADD\s+(?:COLUMN\s+)?`?(\w+)`?\s+\w")
CREATE_SPLIT = re.compile(r"(?im)^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?")
MAX_SQL_BYTES = 25_000_000  # skips the multi-language translation dump


def table_columns(checkout):
    cols = {}
    for p in sorted(Path(checkout).rglob("*.sql")):
        try:
            if p.stat().st_size > MAX_SQL_BYTES:
                continue
            s = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for block in CREATE_SPLIT.split(s)[1:]:
            m = re.match(r"`?(\w+)`?", block)
            if not m:
                continue
            body = block[:block.find("\n)")] if "\n)" in block else block[:6000]
            found = set(x.lower() for x in COL_QUOTED.findall(body))
            found |= set(x.lower() for x in COL_BARE.findall(body))
            cols.setdefault(m.group(1).lower(), set()).update(found)
        for t, c in ALTER_ADD.findall(s):
            cols.setdefault(t.lower(), set()).add(c.lower())
    return cols


def main():
    ap = argparse.ArgumentParser(description="Build harness schema/ownership inputs from public SQL.")
    ap.add_argument("--checkout", type=Path, required=True)
    ap.add_argument("--schema-out", type=Path, required=True)
    ap.add_argument("--ownership-out", type=Path, required=True)
    a = ap.parse_args()
    if not a.checkout.is_dir():
        print("ERROR checkout not found: " + str(a.checkout), file=sys.stderr)
        sys.exit(2)
    cols = table_columns(a.checkout)
    if not cols:
        print("ERROR no CREATE TABLE found; is this an OpenEMR checkout?", file=sys.stderr)
        sys.exit(2)
    own = {t: {c for c in V.OWNKEY if c in cs} for t, cs in cols.items()}
    own = {t: c for t, c in own.items() if c}
    schema_text = "\n".join(sorted(cols)) + "\n"
    own_text = "".join("%s\t%s\n" % (t, c) for t, cs in sorted(own.items()) for c in sorted(cs))
    for path, text in ((a.schema_out, schema_text), (a.ownership_out, own_text)):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        print("%s  lines=%d  sha256=%s" % (path, len(text.splitlines()), digest))
    print("tables=%d ownership_tables=%d (OWNKEY from the harness)" % (len(cols), len(own)))


if __name__ == "__main__":
    main()
