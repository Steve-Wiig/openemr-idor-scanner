"""Gate the signature-provenance claim against its measured pin.

CI mode (no inputs): the shipped config, the pin and the doc must agree - every
shipped entry is attributed to >=1 published advisory or explicitly flagged,
the pin digest holds, and the doc lists the same entries and flags.

--rederive (local inputs): re-run mine/refine/final on the published subset and
require the deltas to equal the DOCUMENTED ones (flagged shipped-only entries,
the recorded excluded-derivable count, no unexplained param drift). Anything
else is drift and fails.

Trust model matches check_published_scope.py: the pin is measured locally with
inputs CI lacks (corpus, schema, ownership); CI verifies consistency. Editing
pin and doc together is a reviewed change this gate cannot catch.

Exit 0 match; 1 mismatch; 2 missing/unparseable input.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GHSA = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")


def load():
    pin = json.loads((ROOT / "config" / "signature_provenance.json").read_text(encoding="utf-8-sig"))
    sig = json.loads((ROOT / "config" / "advisory_signatures.json").read_text(encoding="utf-8-sig"))
    doc = (ROOT / "docs" / "SIGNATURE_PROVENANCE.md").read_text(encoding="utf-8")
    return pin, sig, doc


def consistency():
    try:
        pin, sig, doc = load()
    except Exception as e:
        print("ERROR missing/unparseable input: %s" % e, file=sys.stderr)
        return 2
    bad = []
    e = pin["entries"]
    digest = hashlib.sha256(json.dumps({"e": e, "f": pin["flagged"]}, sort_keys=True).encode()).hexdigest()
    if digest != pin.get("entries_sha256"):
        bad.append("pin digest does not match its own entries")
    ft = set(pin["flagged"]["tables"]); fp = set(pin["flagged"]["params"])
    if set(e["tables"]) | ft != set(sig["tables"]):
        bad.append("shipped tables != attributed + flagged")
    if set(e["params"]) | fp != set(sig["params"]):
        bad.append("shipped params != attributed + flagged")
    for kind in ("tables", "params"):
        for name, rec in e[kind].items():
            ids = rec.get("advisories", [])
            if not ids or not all(GHSA.match(g) for g in ids):
                bad.append("%s %s: no valid public advisory attribution" % (kind, name))
            if "`%s`" % name not in doc:
                bad.append("%s %s: absent from the doc" % (kind, name))
    for name in sorted(ft | fp):
        if "`%s`" % name not in doc:
            bad.append("flagged %s: absent from the doc" % name)
    if str(pin["excluded_derivable_count"]) not in doc:
        bad.append("excluded-derivable count not stated in the doc")
    if bad:
        print("PROVENANCE DRIFT:")
        for b in bad:
            print("  " + b, file=sys.stderr)
        return 1
    print("PASS provenance: %d tables + %d params attributed, %d flagged entries documented"
          % (len(e["tables"]), len(e["params"]), len(ft) + len(fp)))
    return 0


def rederive(advisories, schema_p, ownership_p):
    sys.path.insert(0, str(ROOT / "research"))
    import validate_temporal as V
    try:
        pin, sig, _ = load()
    except Exception as e:
        print("ERROR %s" % e, file=sys.stderr)
        return 2
    raw = json.loads(Path(advisories).read_text(encoding="utf-8-sig"))
    items = []
    for it in (raw if isinstance(raw, list) else raw.get("advisories", [])):
        if isinstance(it, list):
            items.extend(it)
        elif isinstance(it, dict):
            items.append(it)
    pub = [a for a in items if (a.get("published_at") or "")[:10]]
    schema = set(Path(schema_p).read_text(encoding="utf-8-sig").split())
    own = {}
    for l in Path(ownership_p).read_text(encoding="utf-8-sig").splitlines():
        if "\t" in l:
            t, c = l.split("\t", 1)
            own.setdefault(t.strip().lower(), set()).add(c.strip().lower())
    fin = V.final(V.refine(V.mine(pub), schema), own)
    st = set(sig["tables"]); sp = set(sig["params"])
    dt = set(fin["tables"]); dp = set(fin["params"])
    ft = set(pin["flagged"]["tables"]); fp = set(pin["flagged"]["params"])
    ok = ((st - dt) == ft and (sp - dp) == fp
          and len(dt - st) == pin["excluded_derivable_count"] and not (dp - sp))
    print("published=%d derived=%d/%d shipped=%d/%d" % (len(pub), len(dt), len(dp), len(st), len(sp)))
    print("shipped-only tables=%s params=%s (must equal the flagged sets)" % (sorted(st - dt), sorted(sp - dp)))
    print("derived-only tables=%d (documented: %d)  derived-only params=%d"
          % (len(dt - st), pin["excluded_derivable_count"], len(dp - sp)))
    if not ok:
        print("FAIL re-derivation deltas differ from the documented ones", file=sys.stderr)
        return 1
    print("PASS re-derivation matches the documented deltas")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rederive", action="store_true")
    ap.add_argument("--advisories", type=Path)
    ap.add_argument("--schema", type=Path)
    ap.add_argument("--ownership", type=Path)
    a = ap.parse_args()
    if a.rederive:
        if not (a.advisories and a.schema and a.ownership):
            print("ERROR --rederive needs --advisories --schema --ownership", file=sys.stderr)
            return 2
        return rederive(a.advisories, a.schema, a.ownership)
    return consistency()


if __name__ == "__main__":
    sys.exit(main())
