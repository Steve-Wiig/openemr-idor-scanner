# Signature derivation (methodology)

Reproducible pipeline. Each miner takes explicit paths (no hardcoded workspace).

## Pipeline

1. `mine_signatures.py --advisories <corpus.json> --output derived.json`
   Extract write-target tables + taint params from advisory bodies.
2. `refine_signatures.py --input derived.json --schema <rig_tables.txt> --output clean.json`
   Intersect tables with the real DB schema; keep identifier-shaped params.
3. `final_signatures.py --input clean.json --ownership <ownership_cols2.tsv> --output signatures.json`
   Blocklist semantic collisions, keep ownership-keyed tables, union base prefixes.

`scope_signatures.py` is an alternate ownership filter (ownership_cols.tsv); the shipped
config uses `final_signatures.py` with ownership_cols2.tsv.

The shipped `config/advisory_signatures.json` is this pipeline run on the full published
advisory corpus. The core scanner (`src/scan.py`) consumes it directly.

## Inputs

- Advisory corpus: fetch via `src/fetch_advisories.py`.
- rig_tables.txt: SHOW TABLES from a live OpenEMR database.
- ownership_cols2.tsv: table-TAB-ownership-column pairs (pid, patient_id, foreign_id, encounter, etc.).