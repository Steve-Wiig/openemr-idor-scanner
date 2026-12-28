"""Held-out recall benchmark for the OpenEMR IDOR scanner.

Ground truth is a published advisory's explicit Read:/Write: lists. The frozen
pre-split detector is run at the pre-fix tag (positives) and the patched tag
(negatives). Recall is HELD-OUT when the advisory postdates the signature split:
the signatures were derived without knowledge of it.

Granularity is the form directory, because a form's write may live in a sibling
class file reached from its save handler.

Requires local OpenEMR tag checkouts plus the schema/ownership tables used by
validate_temporal.py. Default paths are the author's rig; edit for other hosts.
"""
import argparse, json, math, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate_temporal as vt

GUARD_STMT = re.compile(r"EncounterFormAccess::assertFormBelongsToSessionPatient\s*\([^;]*?\)\s*;", re.S)
SLASH_TOK = re.compile(r"([A-Za-z0-9_]+)/[A-Za-z0-9_./]*\.php")
PAREN_TOK = re.compile(r"([A-Za-z0-9_]+)\s*\(\s*[A-Za-z0-9_]*\.class\.php")
BARE_CLASS = re.compile(r"[A-Za-z0-9_]+\.class\.php")


def wilson(k, n, z=1.96):
    if n == 0:
        return [0.0, 0.0]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def section(desc, label, stop):
    m = re.search(r"(?m)^" + label + r":\s*(.*?)(?=\n\s*(?:" + stop + r")|\Z)", desc, re.S)
    return m.group(1) if m else ""


def forms_in(text, revdir):
    out = set()
    for m in SLASH_TOK.finditer(text):
        out.add(m.group(1))
    for m in PAREN_TOK.finditer(text):
        out.add(m.group(1))
    for m in BARE_CLASS.finditer(text):
        for p in revdir.glob("interface/forms/*/" + m.group(0)):
            out.add(p.parent.name)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--revisions-dir", type=Path, default=os.environ.get("OPENEMR_REVISIONS"))
    ap.add_argument("--workspace", type=Path, default=os.environ.get("OPENEMR_WORKSPACE"))
    ap.add_argument("--advisories", type=Path, default=Path("output/advisories_test.json"))
    ap.add_argument("--ghsa", default="GHSA-3mg9-27fw-m9j6")
    ap.add_argument("--split", default="2026-07-01")
    ap.add_argument("--pre-tag", default="v8_2_0")
    ap.add_argument("--fix-tag", default="v8_3_0")
    ap.add_argument("--persist-tag", default="v8_5_0")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    if not a.revisions_dir or not a.workspace:
        raise SystemExit("--revisions-dir and --workspace are required "
                         "(or set OPENEMR_REVISIONS / OPENEMR_WORKSPACE)")
    a.revisions_dir = Path(a.revisions_dir)
    a.workspace = Path(a.workspace)

    raw = json.loads(a.advisories.read_text(encoding="utf-8-sig"))
    items = []
    for it in (raw if isinstance(raw, list) else raw.get("advisories", [])):
        if isinstance(it, list):
            items.extend(it)
        elif isinstance(it, dict):
            items.append(it)
    pre = [x for x in items if (x.get("published_at") or "")[:10] and x["published_at"][:10] < a.split]
    adv = next((x for x in items if a.ghsa in (x.get("ghsa_id", "") + " " + x.get("html_url", ""))), None)
    if adv is None:
        print("advisory not found: " + a.ghsa); sys.exit(1)
    desc = adv.get("description") or ""
    pub = (adv.get("published_at") or "")[:10]

    predir = a.revisions_dir / a.pre_tag
    wtext = section(desc, "Write", r"##")
    rtext = section(desc, "Read", r"Write:")
    wall = forms_in(wtext, predir)
    rall = forms_in(rtext, predir)
    write_forms = {f for f in wall if (predir / "interface" / "forms" / f).exists()}
    read_forms = {f for f in (rall - wall) if (predir / "interface" / "forms" / f).exists()}
    nonform = sorted((wall | rall) - write_forms - read_forms)

    print("advisory " + a.ghsa + " published " + pub + "  held_out=" + str(pub >= a.split))
    print("write forms (" + str(len(write_forms)) + "): " + ", ".join(sorted(write_forms)))
    print("read-only forms (" + str(len(read_forms)) + "): " + ", ".join(sorted(read_forms)))
    if nonform:
        print("non-form entries (excluded): " + ", ".join(nonform))

    schema = set(l.strip().lower() for l in (a.workspace / "config" / "rig_tables.txt").read_text(encoding="utf-8-sig").splitlines() if l.strip())
    own = vt.load_own(a.workspace / "config" / "ownership_cols2.tsv")
    pre_sig = vt.final(vt.refine(vt.mine(pre), schema), own)
    ship_sig = json.loads(Path("config/advisory_signatures.json").read_text(encoding="utf-8-sig"))

    def scan(target, advp, sigp, outp):
        cmd = [sys.executable, str(vt.SCAN), "--target", str(target),
               "--advisories", str(advp), "--output", str(outp), "--signatures", str(sigp)]
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r.returncode != 0:
            print("  SCAN FAIL: " + (r.stderr or "")[-300:]); return set()
        return {l["file"] for l in json.loads(outp.read_text(encoding="utf-8")).get("leads", [])}

    def hits(forms, leads):
        return {f for f in forms if any(x.startswith("interface/forms/" + f + "/") for x in leads)}

    def files_of(form, leads):
        return sorted(x for x in leads if x.startswith("interface/forms/" + form + "/"))

    res = {"advisory": a.ghsa, "published_at": pub, "split": a.split,
           "held_out": pub >= a.split, "pre_tag": a.pre_tag, "fix_tag": a.fix_tag,
           "persist_tag": a.persist_tag,
           "extraction": {"write_forms": sorted(write_forms), "read_forms": sorted(read_forms),
                          "non_form_entries": nonform},
           "configs": {}}

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for name, sig, advs in [("pre-split", pre_sig, pre), ("shipped", ship_sig, items)]:
            sigp = t / "s.json"; sigp.write_text(json.dumps(sig), encoding="utf-8")
            advp = t / "a.json"; advp.write_text(json.dumps(advs), encoding="utf-8")
            leads = {}
            for tag in [a.pre_tag, a.fix_tag]:
                print("scanning " + tag + " [" + name + "] ...", flush=True)
                leads[tag] = scan(a.revisions_dir / tag, advp, sigp, t / (tag + ".json"))
            f_pre = hits(write_forms, leads[a.pre_tag])
            f_fix = hits(write_forms, leads[a.fix_tag])
            still = {f: files_of(f, leads[a.fix_tag]) for f in sorted(f_pre & f_fix)}
            entry = {
                "tables": len(sig["tables"]), "params": len(sig.get("params", [])),
                "recall": {"k": len(f_pre), "n": len(write_forms),
                           "pct": round(100 * len(f_pre) / max(1, len(write_forms)), 1),
                           "wilson95": wilson(len(f_pre), len(write_forms))},
                "missed": sorted(write_forms - f_pre),
                "clearance": {"k": len(f_pre - f_fix), "n": len(f_pre),
                              "wilson95": wilson(len(f_pre - f_fix), len(f_pre))},
                "still_flagged": still,
                "read_list_forms_flagged": {"k": len(hits(read_forms, leads[a.pre_tag])), "n": len(read_forms)},
            }
            res["configs"][name] = entry
            print("  recall %d/%d = %.1f%%  cleared %d/%d  still=%s  missed=%s" % (
                entry["recall"]["k"], entry["recall"]["n"], entry["recall"]["pct"],
                entry["clearance"]["k"], entry["clearance"]["n"],
                list(still), entry["missed"]))

        sigp = t / "s.json"; sigp.write_text(json.dumps(ship_sig), encoding="utf-8")
        advp = t / "a.json"; advp.write_text(json.dumps(items), encoding="utf-8")
        print("scanning " + a.persist_tag + " [persistence] ...", flush=True)
        lp = scan(a.revisions_dir / a.persist_tag, advp, sigp, t / "persist.json")
        res["persistence"] = {f: files_of(f, lp) for f in sorted(hits(write_forms, lp))}

        print("guard-removal sensitivity ...", flush=True)
        base = hits(write_forms, scan(a.revisions_dir / a.fix_tag, advp, sigp, t / "base.json"))
        stripped = reflag = noguard = 0
        for form in sorted(write_forms - base):
            dst = t / ("m_" + form) / "interface" / "forms" / form
            shutil.copytree(a.revisions_dir / a.fix_tag / "interface" / "forms" / form, dst,
                            ignore=shutil.ignore_patterns(".git"))
            n = 0
            for php in dst.rglob("*.php"):
                c = php.read_text(encoding="utf-8", errors="replace")
                new, k = GUARD_STMT.subn("", c)
                if k:
                    php.write_text(new, encoding="utf-8"); n += k
            if n == 0:
                noguard += 1; continue
            stripped += 1
            iso = dst.parents[2]
            if form in hits({form}, scan(iso, advp, sigp, iso / "out.json")):
                reflag += 1
        res["guard_sensitivity"] = {"stripped": stripped, "reflagged": reflag, "noguard": noguard,
                                    "wilson95": wilson(reflag, stripped)}
        print("  stripped=%d reflagged=%d noguard=%d" % (stripped, reflag, noguard))

    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print("wrote " + str(a.out))


if __name__ == "__main__":
    main()