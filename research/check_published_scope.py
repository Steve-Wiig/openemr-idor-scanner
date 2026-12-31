"""Gate the published per-file records against the measured cleared set.

SECURITY.md withholds per-file records for unpatched findings. The one published
exception is the remediation-cleared set in docs/TEMPORAL_LABELS.md. This script
parses that table and compares it with config/published_scope.json, a pin recorded
from the temporal harness run that produced the set.

Trust model is the same as lead_fingerprint.py: the pin is measured locally with
inputs CI does not have (OpenEMR checkouts), and CI verifies the document against
it. Editing both together is a reviewed change, not something this gate can catch.

Exit 0 match; 1 mismatch; 2 pin or document missing/unparseable.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "TEMPORAL_LABELS.md"
PIN = ROOT / "config" / "published_scope.json"


def main():
    if not DOC.exists() or not PIN.exists():
        print("ERROR missing %s or %s" % (DOC.name, PIN.name), file=sys.stderr)
        return 2
    paths = sorted(set(re.findall(r"^\|\s*`([^`]+\.php)`", DOC.read_text(encoding="utf-8"), re.M)))
    if not paths:
        print("ERROR no file paths parsed from the records table", file=sys.stderr)
        return 2
    pin = json.loads(PIN.read_text(encoding="utf-8-sig"))
    want = sorted(pin.get("paths", []))
    if not want:
        print("ERROR pin contains no paths", file=sys.stderr)
        return 2
    if hashlib.sha256("\n".join(want).encode("utf-8")).hexdigest() != pin.get("paths_sha256"):
        print("ERROR pin digest does not match its own path list", file=sys.stderr)
        return 2
    extra = sorted(set(paths) - set(want))
    missing = sorted(set(want) - set(paths))
    print("published records: %d   measured cleared set: %d" % (len(paths), len(want)))
    if extra or missing:
        for p in extra:
            print("  NOT IN CLEARED SET", p, file=sys.stderr)
        for p in missing:
            print("  MISSING FROM DOC", p, file=sys.stderr)
        return 1
    print("PASS published scope matches the measured cleared set")
    return 0


if __name__ == "__main__":
    sys.exit(main())
