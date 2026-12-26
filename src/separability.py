"""Separability statistics for the labeled IDOR feature corpus (no model fitting)."""
from __future__ import annotations

import json
import statistics
from pathlib import Path
from typing import Any, Dict, List, Tuple


def load_corpus(path: Path) -> List[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _best_split(tp_vals: List[float], fp_vals: List[float]) -> Tuple[float, int, int, str]:
    """Best threshold by total correct classifications, testing both directions.
    Returns (thr, tp_captured, fp_excluded, direction)."""
    all_vals = sorted(set(tp_vals + fp_vals))
    if len(all_vals) < 2:
        return (0.0, 0, 0, "none")
    best = (0.0, 0, 0, "none")
    best_score = -1
    for i in range(len(all_vals) - 1):
        thr = (all_vals[i] + all_vals[i + 1]) / 2.0
        tp_cap_a = sum(1 for v in tp_vals if v >= thr)
        fp_excl_a = sum(1 for v in fp_vals if v < thr)
        tp_cap_b = sum(1 for v in tp_vals if v <= thr)
        fp_excl_b = sum(1 for v in fp_vals if v > thr)
        for (tp_cap, fp_excl, direction) in [
            (tp_cap_a, fp_excl_a, "high=TP"),
            (tp_cap_b, fp_excl_b, "low=TP"),
        ]:
            score = tp_cap + fp_excl
            if score > best_score:
                best_score = score
                best = (thr, tp_cap, fp_excl, direction)
    return best


def run_separability(corpus_path: Path) -> Dict[str, Any]:
    rows = load_corpus(corpus_path)
    tps = [r for r in rows if r.get("label") == "TP"]
    fps = [r for r in rows if r.get("label") == "FP"]

    feature_names = set()
    for r in rows:
        feature_names.update(r.get("features", {}).keys())

    report: Dict[str, Any] = {}
    for name in sorted(feature_names):
        tp_vals = [float(r["features"][name]) for r in tps if name in r.get("features", {})]
        fp_vals = [float(r["features"][name]) for r in fps if name in r.get("features", {})]
        if not tp_vals and not fp_vals:
            continue
        thr, tp_cap, fp_excl, direction = _best_split(tp_vals, fp_vals)
        report[name] = {
            "tp_count": len(tp_vals),
            "fp_count": len(fp_vals),
            "tp_mean": round(statistics.mean(tp_vals), 4) if tp_vals else None,
            "fp_mean": round(statistics.mean(fp_vals), 4) if fp_vals else None,
            "tp_min": min(tp_vals) if tp_vals else None,
            "tp_max": max(tp_vals) if tp_vals else None,
            "fp_min": min(fp_vals) if fp_vals else None,
            "fp_max": max(fp_vals) if fp_vals else None,
            "best_threshold": round(thr, 4),
            "direction": direction,
            "tp_captured": tp_cap,
            "fp_excluded": fp_excl,
            "score": tp_cap + fp_excl,
            "baseline": max(len(tps), len(fps)),
            "tp_recall": round(tp_cap / len(tps), 4) if tps else 0.0,
        }
    return report
