"""Fetch published OpenEMR security advisories (Link-header cursor pagination).

Exit codes: 0 complete; 2 request/response error; 3 partial or empty corpus
(override with --allow-partial, which writes a .meta.json sidecar marking it).
"""
import argparse, json, os, re, sys
from pathlib import Path
import requests
NEXT_RX = re.compile(r"<([^>]+)>;\s*rel=.next.")
def main():
    ap = argparse.ArgumentParser(description="Fetch published OpenEMR security advisories.")
    ap.add_argument("--repo", default="openemr/openemr")
    ap.add_argument("--token", default=os.environ.get("GITHUB_TOKEN"))
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--max-pages", type=int, default=100)
    ap.add_argument("--allow-partial", action="store_true",
                    help="Accept a partial/empty corpus explicitly; writes <output>.meta.json marking it")
    a = ap.parse_args()
    h = {"Accept": "application/vnd.github+json", "User-Agent": "openemr-idor-scanner"}
    if a.token:
        h["Authorization"] = "Bearer " + a.token
    else:
        print("note: no token; unauthenticated requests are rate-limited (60/hr)", flush=True)
    url = "https://api.github.com/repos/" + a.repo + "/security-advisories"
    params = {"per_page": 100}
    out, seen, page = [], set(), 0
    next_url = None
    while url and page < a.max_pages:
        try:
            r = requests.get(url, headers=h, params=params, timeout=20)
        except requests.RequestException as e:
            print("ERROR request failed:", e, file=sys.stderr); sys.exit(2)
        if r.status_code != 200:
            print("ERROR", r.status_code, r.text[:200], file=sys.stderr); sys.exit(2)
        batch = r.json()
        if not isinstance(batch, list):
            print("ERROR unexpected response shape", file=sys.stderr); sys.exit(2)
        new = [x for x in batch if x.get("ghsa_id") not in seen]
        for x in new:
            seen.add(x.get("ghsa_id"))
        out.extend(new)
        page += 1
        print("  page %d: +%d (total %d)" % (page, len(new), len(out)), flush=True)
        m = NEXT_RX.search(r.headers.get("Link", ""))
        next_url = m.group(1) if m else None
        if not m or not new:
            break
        url = next_url
        params = None
    partial = next_url is not None
    empty = not out
    if (partial or empty) and not a.allow_partial:
        why = "page cap reached with more pages available" if partial else "corpus is empty"
        print("ERROR: advisory corpus is PARTIAL (" + why + ").", file=sys.stderr)
        print("A partial corpus corrupts the known/novel split: known paths not in the corpus read as novel.", file=sys.stderr)
        print("Use a token and/or raise --max-pages, or pass --allow-partial to accept it explicitly.", file=sys.stderr)
        sys.exit(3)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(out, indent=2), encoding="utf-8")
    if partial or empty:
        meta = {"partial": bool(partial), "empty": bool(empty), "advisories": len(out),
                "pages": page, "max_pages": a.max_pages, "repo": a.repo}
        Path(str(a.output) + ".meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        print("WARNING: PARTIAL corpus written (--allow-partial); sidecar " + str(a.output) + ".meta.json", file=sys.stderr)
    print("fetched", len(out), "advisories ->", a.output, flush=True)
if __name__ == "__main__":
    main()