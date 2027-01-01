# Measurement log

Every change under `src/` is followed by a remeasure: the fingerprint harness
re-scans all six pinned OpenEMR tags and compares per-tag lead-file-set hashes
against the committed baseline, then `--check` runs in both modes (CI/matrix and
FULL/rescan). The rows below are derived from the git history of
`config/lead_fingerprint.json` itself, so a reader with a clone can verify each
(`git show <commit>`). CI's fingerprint step is a matrix/document consistency
check; the five-tag rescan runs locally where the checkouts exist.

| Fingerprint commit | Scanner pin | Subject |
|---|---|---|
| `70fd1a8` | `76f4d4d` | chore: remeasure after the coverage counters |
| `986c951` | `a2d8403` | chore: remeasure after the bag-handoff gate; reconcile the corrected label |
| `9364cd8` | `e564713` | measure: extend the matrix to v8_6_0; pin records the last src-changing commit |
| `e6a95ed` | `e564713` | chore: remeasure after the shared-config-locator fix |
| `f1f3c95` | `11b765e` | chore: remeasure after controller index reliability fixes |
| `ac7641b` | `0f31401` | chore: remeasure after gates string-awareness fixes |
| `6b663ae` | `a520573` | chore: remeasure after controller string-awareness fixes |
| `154b293` | `3b3c297` | chore: remeasure after the import-side-effect refactor |
