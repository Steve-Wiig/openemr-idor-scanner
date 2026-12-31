"""Assemble a labeled feature corpus for the IDOR ML foundation."""
from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import idor_gates as G
from idor_features import extract_features
from lead_schema import write_objects

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = REPO_ROOT / "data"
CORPUS_PATH = DATA_DIR / "corpus.jsonl"
LABELS_FILE = DATA_DIR / "adjudicated" / "labels.jsonl"
ADVERSARIAL_DIR = REPO_ROOT / "tests" / "adversarial" / "fixtures"
ADVERSARIAL_LABELS_FILE = ADVERSARIAL_DIR.parent / "labels.json"
OUTPUT_DIR = REPO_ROOT / "output"

# No local default: set OPENEMR_REVISIONS to resolve historical source text.
_REV_ENV = os.environ.get("OPENEMR_REVISIONS")
OPENEMR_REVISIONS = Path(_REV_ENV) if _REV_ENV else None
DEFAULT_OPENEMR_VERSION = "v8_5_0"

CORPUS_PREFIXES = ["form_", "therapy_groups_", "patient_data", "insurance_data", "employer_data"]

# Seed leads may reference non-public findings: keep them LOCAL ONLY.
# Loaded from config/seed_leads.local.json (gitignored). Public default: empty.
SEED_LEADS_FILE = REPO_ROOT / "config" / "seed_leads.local.json"


def _load_seed_leads() -> List[Tuple[str, str, Optional[str], str]]:
    if not SEED_LEADS_FILE.exists():
        return []
    try:
        data = json.loads(SEED_LEADS_FILE.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError:
        return []
    out: List[Tuple[str, str, Optional[str], str]] = []
    for e in data:
        if isinstance(e, dict) and e.get("file") and e.get("label") in ("TP", "FP"):
            out.append((e["file"], e["label"], e.get("fp_class"), e.get("source", "seed")))
    return out


SEED_LEADS: List[Tuple[str, str, Optional[str], str]] = []


SOURCE_FALLBACKS = []


def _record_source_fallback(rel_path, requested, actual):
    """Record and announce a source resolved from a different version than asked."""
    import sys
    SOURCE_FALLBACKS.append({"file": rel_path, "requested": requested, "used": actual})
    print("WARNING: source for %s taken from %s (requested %s)"
          % (rel_path, actual, requested or "any"), file=sys.stderr)


def _openemr_source(rel_path: str, version: Optional[str] = None) -> Optional[str]:
    """Resolve a file from a local OpenEMR checkout.

    Preference order: the requested version, then DEFAULT_OPENEMR_VERSION, then
    any available checkout. Every substitution is recorded in SOURCE_FALLBACKS and
    warned on stderr, so a corpus row built from a different version than requested
    is visible rather than silent. An unresolved file returns None (a skip), never
    an empty string.
    """
    if OPENEMR_REVISIONS is None:
        return None
    order = []
    if version:
        order.append(version)
    if DEFAULT_OPENEMR_VERSION not in order:
        order.append(DEFAULT_OPENEMR_VERSION)
    for v in order:
        c = OPENEMR_REVISIONS / v / rel_path
        if c.exists():
            try:
                text = c.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            if version and v != version:
                _record_source_fallback(rel_path, version, v)
            return text
    if OPENEMR_REVISIONS.exists():
        for vdir in sorted(OPENEMR_REVISIONS.iterdir()):
            c = vdir / rel_path
            if c.exists():
                try:
                    text = c.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    continue
                _record_source_fallback(rel_path, version, vdir.name)
                return text
    return None
def _repo_source(rel_path: str) -> Optional[str]:
    for base in [REPO_ROOT, REPO_ROOT / "tests"]:
        c = base / rel_path
        if c.exists():
            try:
                return c.read_text(encoding="utf-8", errors="replace")
            except Exception:
                pass
    return None


def resolve_source_text(rel_path: str, version: Optional[str] = None) -> Optional[str]:
    text = _repo_source(rel_path)
    if text is not None:
        return text
    return _openemr_source(rel_path, version)


def _load_labels_jsonl() -> Dict[str, dict]:
    result: Dict[str, dict] = {}
    if not LABELS_FILE.exists():
        return result
    for line in LABELS_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        label = rec.get("label")
        if label not in ("TP", "FP"):
            continue
        file_path = rec.get("file", "")
        result[file_path] = {
            "label": label,
            "fp_class": rec.get("fp_class"),
            "version": rec.get("version", DEFAULT_OPENEMR_VERSION),
            "source": "labels.jsonl",
        }
    return result


def _load_adversarial_labels() -> Dict[str, dict]:
    result: Dict[str, dict] = {}
    if not ADVERSARIAL_LABELS_FILE.exists():
        return result
    try:
        labels = json.loads(ADVERSARIAL_LABELS_FILE.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return result
    for rel, expected in labels.items():
        if expected == "VULN":
            result[rel] = {"label": "TP", "fp_class": None, "source": "adversarial-fixtures"}
        elif expected == "SAFE":
            result[rel] = {"label": "FP", "fp_class": None, "source": "adversarial-fixtures"}
    return result


def _load_known_vulns() -> List[str]:
    p = REPO_ROOT / "config" / "known_vulns.json"
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []
    paths: List[str] = []
    if isinstance(data, list):
        for entry in data:
            if isinstance(entry, str):
                paths.append(entry)
            elif isinstance(entry, dict):
                rel = entry.get("file") or entry.get("path") or ""
                if rel:
                    paths.append(rel)
    return paths


def _extract_version_from_filename(filename: str) -> str:
    m = re.search(r"v\d+_\d+_\d+", filename)
    return m.group(0) if m else DEFAULT_OPENEMR_VERSION


def _lead_line(lead: dict) -> int:
    line = int(lead.get("line", 0))
    if line == 0 and lead.get("unguarded"):
        line = lead["unguarded"][0]["line"]
    if line == 0 and lead.get("chain"):
        line = lead["chain"][0].get("line", 0)
    return line


def _synthesize_lead(source_text: str, file_path: str) -> dict:
    analysis = G.analyze(source_text, CORPUS_PREFIXES)
    lead: dict = {"file": file_path, "line": 1, "method": "synthetic", "unguarded": [], "chain": []}
    if analysis["unguarded_writes"]:
        t, ln, src, vs, where = analysis["unguarded_writes"][0][:5]
        lead["line"] = ln
        lead["unguarded"] = write_objects(file_path, [analysis["unguarded_writes"][0]])
    elif analysis["guarded_writes"]:
        t, ln, src, vs, where = analysis["guarded_writes"][0]
        lead["line"] = ln
    return lead


def _record(lead: dict, source_text: str, version: str, file_path: str,
            label: str, fp_class: Optional[str], source: str) -> dict:
    return {
        "lead_id": f"{version}:{file_path}:{_lead_line(lead)}",
        "version": version,
        "file": file_path,
        "label": label,
        "fp_class": fp_class,
        "features": extract_features(lead, source_text, use_ast=False),
        "label_source": source,
    }


def _lookup_label(rel: str, label_bank: Dict[str, dict], adv_labels: Dict[str, dict],
                  known_vulns: List[str], seed_leads: List[Tuple[str, str, Optional[str], str]]) -> Optional[dict]:
    if rel in label_bank:
        return label_bank[rel]
    base = Path(rel).name
    if base in adv_labels:
        return adv_labels[base]
    if rel in adv_labels:
        return adv_labels[rel]
    if rel in known_vulns:
        return {"label": "TP", "fp_class": None, "source": "known-vulns"}
    for seed_path, seed_label, seed_fc, seed_src in seed_leads:
        if seed_path == rel or rel.endswith("/" + seed_path):
            return {"label": seed_label, "fp_class": seed_fc, "source": seed_src}
    return None


def build_corpus() -> List[dict]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    records: List[dict] = []
    seen: set = set()

    label_bank = _load_labels_jsonl()
    adv_labels = _load_adversarial_labels()
    known_vulns = _load_known_vulns()
    seed_leads = _load_seed_leads()

    if OUTPUT_DIR.exists():
        for out_file in sorted(OUTPUT_DIR.glob("*.json")):
            version = _extract_version_from_filename(out_file.name)
            try:
                data = json.loads(out_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
            # Handle both dict-with-leads and bare-list output formats
            if isinstance(data, dict):
                leads = data.get("leads", [])
            elif isinstance(data, list):
                leads = data
            else:
                continue
            if not isinstance(leads, list):
                continue
            for lead in leads:
                if not isinstance(lead, dict):
                    continue
                rel = lead.get("file", "")
                if not rel:
                    continue
                label_info = _lookup_label(rel, label_bank, adv_labels, known_vulns, seed_leads)
                if label_info is None:
                    continue
                line = _lead_line(lead)
                dedup_key = (rel, line)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                text = resolve_source_text(rel, version)
                if text is None:
                    continue
                records.append(_record(lead, text, version, rel,
                              label_info["label"], label_info["fp_class"], label_info["source"]))

    if ADVERSARIAL_DIR.exists():
        for fixture in sorted(ADVERSARIAL_DIR.rglob("*.php")):
            rel = str(fixture.relative_to(ADVERSARIAL_DIR)).replace("\\", "/")
            base = fixture.name
            label_info = adv_labels.get(base) or adv_labels.get(rel)
            if label_info is None:
                continue
            text = resolve_source_text(rel) or _repo_source(str(fixture))
            if text is None:
                continue
            lead = _synthesize_lead(text, base)
            if not lead["unguarded"]:
                continue
            line = _lead_line(lead)
            dedup_key = (base, line)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            records.append(_record(lead, text, DEFAULT_OPENEMR_VERSION, base,
                          label_info["label"], label_info["fp_class"], label_info["source"]))

    for seed_path, seed_label, seed_fc, seed_src in seed_leads:
        if seed_path in label_bank:
            continue
        base = Path(seed_path).name
        if base in adv_labels:
            continue
        if seed_path in known_vulns:
            continue
        if any(r["file"] == seed_path for r in records):
            continue
        text = resolve_source_text(seed_path, DEFAULT_OPENEMR_VERSION)
        if text is None:
            print(f"WARNING seed source not found, skipping: {seed_path}", file=sys.stderr)
            continue
        lead = _synthesize_lead(text, seed_path)
        line = _lead_line(lead)
        dedup_key = (seed_path, line)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        records.append(_record(lead, text, DEFAULT_OPENEMR_VERSION, seed_path,
                      seed_label, seed_fc, seed_src))

    total = len(records)
    if total < 15:
        print(f"STOP: only {total} labels assembled (<15 required). Corpus not written.", file=sys.stderr)
        sys.exit(1)

    insufficient = total < 20

    with CORPUS_PATH.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")

    tps = sum(1 for r in records if r["label"] == "TP")
    fps = total - tps
    fp_classes = Counter(r["fp_class"] for r in records if r["fp_class"])
    sources = Counter(r["label_source"] for r in records)
    print(f"Corpus written: {CORPUS_PATH}")
    print(f"Total={total} TP={tps} FP={fps}")
    print("Per FP class:", dict(fp_classes))
    print("Per label source:", dict(sources))
    if insufficient:
        print("INSUFFICIENT FOR MODELING - do not fit a model.")
    return records


def main():
    build_corpus()


if __name__ == "__main__":
    main()
