"""Lead-set fingerprint: enforce the published remediation matrix.

Two independent checks:

1. Matrix consistency (always available): counts in README.md must equal the
   committed baseline. Catches documentation drift.
2. Lead-set rescan (requires local OpenEMR tag checkouts): recompute per-tag lead
   sets and compare hashes. Catches detector-induced drift. Skipped EXPLICITLY
   when checkouts are absent, never silently passed.

The baseline records scanner commit, config hash, corpus hash and tag commits so a
measurement is attributable to exact inputs. It stores counts and hashes only,
never file paths.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TAGS = ["v7_0_4", "v8_2_0", "v8_3_0", "v8_4_1", "v8_5_0", "v8_6_0"]
ROW = re.compile(r"(?m)^\|\s*(v[\w_]+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|$")


def sha(p):
    """Hash with line endings normalised to LF, matching the committed git blob.

    A checkout with core.autocrlf gives CRLF in the working tree, so hashing raw
    bytes produces a pin no reader of the published file can reproduce.
    """
    return hashlib.sha256(Path(p).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def git(*a, cwd=None):
    r = subprocess.run(["git"] + list(a), cwd=cwd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    return r.stdout.strip() if r.returncode == 0 else ""


def _dirty():
    """True when scanner source differs from HEAD.

    Path-limited to src/: documentation edits and the baseline artifact itself do not
    change detector behaviour. The baseline is tracked, so counting it would make a
    clean measurement impossible to record. Configuration drift is caught separately
    by the config_sha256 pin.
    """
    return bool(git("status", "--porcelain", "--", "src/", cwd=str(REPO)))


def flatten(raw):
    items = []
    for it in (raw if isinstance(raw, list) else raw.get("advisories", [])):
        if isinstance(it, list):
            items.extend(it)
        elif isinstance(it, dict):
            items.append(it)
    return items


def scan(revdir, tag, advp, outp):
    r = subprocess.run([sys.executable, str(REPO / "src" / "scan.py"),
                        "--target", str(revdir / tag), "--advisories", str(advp),
                        "--output", str(outp)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise SystemExit("scan failed for " + tag + ": " + (r.stderr or "")[-300:])
    leads = json.loads(outp.read_text(encoding="utf-8")).get("leads", [])
    files = sorted(l["file"] for l in leads)
    novel = sum(1 for l in leads if not l.get("known"))
    return {"tag_commit": git("rev-parse", "HEAD", cwd=str(revdir / tag)),
            "leads": len(leads), "novel": novel, "known": len(leads) - novel,
            "files_sha256": hashlib.sha256("\n".join(files).encode()).hexdigest()}


def build(revdir, advs):
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        advp = t / "a.json"
        advp.write_text(json.dumps(flatten(json.loads(advs.read_text(encoding="utf-8-sig")))),
                        encoding="utf-8")
        tags = {}
        for tag in TAGS:
            print("  scanning " + tag + " ...", flush=True)
            tags[tag] = scan(revdir, tag, advp, t / (tag + ".json"))
    # The pin records the commit that last changed detection code, not HEAD.
    # Regenerating after a docs-only commit must not move it off the code that
    # produced the counts; nothing under src/ has changed since that commit, so
    # detection at HEAD is identical to it by construction.
    pin = git("log", "-1", "--format=%h", "--", "src/", cwd=str(REPO))
    if not pin:
        raise SystemExit("--write cannot determine the last commit touching src/ "
                         "(shallow clone?); fetch history before measuring")
    return {"schema_version": "1.0",
            "scanner_commit": pin,
            "scanner_dirty": _dirty(),
            "config_sha256": sha(REPO / "config" / "advisory_signatures.json"),
            "corpus_sha256": sha(advs),
            "tags": tags}


def check_pins(base):
    """Provenance pins must hold, not just counts. A gate that passes over a stale
    pin manufactures confidence, which is worse than having no gate."""
    bad = []
    cfg = REPO / "config" / "advisory_signatures.json"
    if not cfg.exists():
        # Missing config = error, never a skip: a scanner running on fallback
        # prefixes is not the measured scanner the baseline describes.
        bad.append("config_sha256: shipped signature config missing (fallback vocabulary is not the measured scanner)")
    elif sha(cfg) != base.get("config_sha256"):
        bad.append("config_sha256 does not match the shipped signature file")
    text = (REPO / "README.md").read_text(encoding="utf-8")
    m = re.search(r"Measured at scanner `([0-9a-f]{7,})`", text)
    if not m:
        bad.append("README carries no scanner pin")
    elif m.group(1) != base.get("scanner_commit"):
        bad.append("README scanner pin %s != baseline %s" % (m.group(1), base.get("scanner_commit")))
    return bad


def check_fixture_count():
    """Stated fixture counts must equal labels.json. No scan required, so CI can run it."""
    lab = REPO / "tests" / "adversarial" / "labels.json"
    if not lab.exists():
        return ["labels.json missing"]
    n = len(json.loads(lab.read_text(encoding="utf-8")))
    bad = []
    # Only live documents are count-gated. BUILD_REPORT.md is archived history
    # (docs/archive/): its numbers describe a past experiment and must not be
    # asserted against the current fixture count. README and ROADMAP carry the
    # live claims, so dropping the archived entry loses no coverage.
    pats = [("README.md", r"(\d+) labeled PHP fixtures"),
            ("ROADMAP.md", r"(\d+) regression fixtures")]
    for rel, pat in pats:
        p = REPO / rel
        if not p.exists():
            # Missing gated document = error, never a silent skip. The old
            # `continue` dropped the assertion while the gate still printed
            # PASS, so deleting a doc (even via git rm) hollowed out coverage
            # invisibly. Unconditional: a committed deletion must fail too.
            bad.append(rel + ": missing (a gated document must be present)")
            continue
        m = re.search(pat, p.read_text(encoding="utf-8"))
        if not m:
            bad.append(rel + ": no fixture count found")
            continue
        nums = {int(g) for g in m.groups()}
        if nums != {n}:
            bad.append("%s: states %s, labels.json has %d" % (rel, sorted(nums), n))
    return bad


def check_matrix(base):
    text = (REPO / "README.md").read_text(encoding="utf-8")
    rows = {m.group(1): (int(m.group(2)), int(m.group(3)), int(m.group(4)))
            for m in ROW.finditer(text)}
    bad = []
    for tag in TAGS:
        if tag not in rows:
            bad.append(tag + ": no README row")
            continue
        exp = base["tags"][tag]
        want = (exp["leads"], exp["novel"], exp["known"])
        if rows[tag] != want:
            bad.append("%s: README %s != baseline %s" % (tag, rows[tag], want))
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--revisions-dir", type=Path,
                    default=os.environ.get("OPENEMR_REVISIONS"))
    ap.add_argument("--advisories", type=Path,
                    default=os.environ.get("OPENEMR_ADVISORIES"))
    ap.add_argument("--baseline", type=Path, default=REPO / "config" / "lead_fingerprint.json")
    a = ap.parse_args()

    if a.write:
        if not a.revisions_dir or not a.advisories:
            raise SystemExit("--write requires --revisions-dir and --advisories "
                             "(or OPENEMR_REVISIONS / OPENEMR_ADVISORIES)")
        base = build(Path(a.revisions_dir), Path(a.advisories))
        a.baseline.write_text(json.dumps(base, indent=2) + "\n", encoding="utf-8")
        print("wrote " + str(a.baseline))
        for tag in TAGS:
            e = base["tags"][tag]
            print("  %-8s leads=%d novel=%d known=%d" % (tag, e["leads"], e["novel"], e["known"]))
        return

    if not a.baseline.exists():
        raise SystemExit("baseline missing: " + str(a.baseline))
    base = json.loads(a.baseline.read_text(encoding="utf-8"))

    bad = check_matrix(base) + check_fixture_count() + check_pins(base)
    if bad:
        print("MATRIX DRIFT:")
        for b in bad:
            print("  " + b)
    else:
        print("matrix consistency: OK (README counts == baseline)")

    rescan = False
    if a.revisions_dir and a.advisories and Path(a.revisions_dir).exists():
        print("re-scanning to verify lead-set hashes ...")
        now = build(Path(a.revisions_dir), Path(a.advisories))
        for tag in TAGS:
            if now["tags"][tag]["files_sha256"] != base["tags"][tag]["files_sha256"]:
                bad.append(tag + ": lead-set hash changed")
        rescan = True
    else:
        print("lead-set rescan: SKIPPED (OpenEMR tag checkouts not available). "
              "Only matrix consistency was verified.")

    if bad:
        print("FAIL")
        sys.exit(1)
    print("PASS" + (" (matrix + lead-set hashes)" if rescan else " (matrix only)"))


if __name__ == "__main__":
    main()