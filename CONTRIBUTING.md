# Contributing

## Running tests

Two entry points run the same checks:

- `python tests/run_all.py` - the canonical CI gate (seven groups, script mode).
- `python -m pytest -q` - standard discovery (37 tests: 31 granular gate tests
  plus script bridges). `pip install -e ".[dev]"` installs pytest.

The bridges run each script-mode suite in a subprocess so there is one source of
truth for the checks. Coverage reporting is deliberately not claimed: subprocess
suites are invisible to coverage without subprocess hooks, so a coverage number
would only measure the in-process gate tests.

## Adding an adversarial fixture

A fixture must satisfy BOTH gates or it reads as SAFE without ever reaching write
analysis, which invalidates the red baseline:

1. Reach gate: a `require_once("../../globals.php")` (or equivalent) include.
2. Parameter gate: a request read of an actual identifier key from the shipped
   vocabulary (`$_GET['pid']`, `$_GET['formid']`, `filter_input(INPUT_GET,'id',...)`,
   or a `->query->`/`->request->` bag accessor). `$_POST['note']` or `$_GET['weight']`
   do NOT satisfy it.

Before writing the fix, print `reach`, `param`, and `owned` from `scan.verdict()` on
the candidate fixture. Verify red/green on the SPECIFIC fixture line, not the suite
exit code. Pair every detector fix with a SAFE and a VULN fixture so a
blanket-suppression "fix" cannot pass.

## Re-measuring after a `src/` change

The measurement pin ("Measured at scanner `<sha>`") records the commit whose
detector produced the published counts. The fingerprint dirty-check is scoped to
`src/`, so a docs-only commit legitimately leaves the pin at an earlier SHA; any
`src/` change requires a remeasure.

Protocol (each step has aborted a real run when skipped):
- Materialise the old scanner from `git show <rev>:src/*.py` plus its era-matched
  config into a temp dir; run old-vs-new with ONE variable held. For per-write
  attribution call `analyze()` from both modules with identical prefixes.
- A/B the lead set across all five pinned tags before committing a regenerated
  baseline. Abort if a filed true positive is removed.
- Runtime: discard a warm-up, then alternate old/new runs and take medians. Never
  compare a first-ever cold tree read against a warm one. Abort if new > 1.5x old.
- Regenerate `config/lead_fingerprint.json` and reconcile every published count to
  the harness output, not to a separate script.

## Disclosure gate (before any public commit)

grep for private-finding names, private GHSA fragments, and rig credentials. Never
publish unpatched finding paths. Advisory-derived artifacts can silently carry
private findings; the signature config is derived only from published advisories.

## Windows edit-script hygiene

Every `write_text` in a patch/revert helper must pass `newline="\n"` or it writes
CRLF over committed LF and leaves a line-endings-only dirty tree. Parse
`git status --porcelain` with `line[3:]` on the RAW output (do not `.strip()` it
first); parse `git diff --name-only` with `.strip()` (plain paths, no XY prefix).
