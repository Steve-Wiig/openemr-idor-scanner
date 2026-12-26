"""Fetch published OpenEMR security advisories (Link-header cursor pagination)."""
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
    a = ap.parse_args()
    h = {"Accept": "application/vnd.github+json", "User-Agent": "openemr-idor-scanner"}
    if a.token:
        h["Authorization"] = "Bearer " + a.token
    else:
        print("note: no token; unauthenticated requests are rate-limited (60/hr)", flush=True)
    url = "https://api.github.com/repos/" + a.repo + "/security-advisories"
    params = {"per_page": 100}
    out, seen, page = [], set(), 0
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
        if not m or not new:
            break
        url = m.group(1)
        params = None
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("fetched", len(out), "advisories ->", a.output, flush=True)
if __name__ == "__main__":
    main()