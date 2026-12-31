# Measurement log

Every change under `src/` is followed by a remeasure: the fingerprint harness
re-scans all five pinned OpenEMR tags and compares per-tag lead-file-set hashes
against the committed baseline, then `--check` runs in both modes (CI/matrix and
FULL/rescan). The rows below are derived from the git history of
`config/lead_fingerprint.json` itself, so a reader with a clone can verify each
(`git show <commit>`). CI's fingerprint step is a matrix/document consistency
check; the five-tag rescan runs locally where the checkouts exist.

| Fingerprint commit | Scanner pin | Subject |
|---|---|---|
| `154b293` | `3b3c297` | chore: remeasure after the import-side-effect refactor |
| `ce35a5c` | `9948dc9` | chore: remeasure after --fail-on-read-errors |
| `bcfced4` | `11b4064` | chore: fingerprint after split-literal WHERE fix |
| `d6bfee4` | `2aeeaab` | chore: fingerprint after where_truncated; metadata-only change |
| `ad70ae6` | `e15ef6c` | chore: fingerprint after CI-gate flags; additive change |
| `7aad15d` | `c129efd` | chore: fingerprint after schema 2.0; serialization-only change |
| `185620c` | `c0057a2` | chore: fingerprint after request-object support; matrix 47/48/32/30/30 |
| `ba0b4c7` | `1a64b37` | chore: fingerprint after closure-wrapper bind fix; 56 fixtures |
