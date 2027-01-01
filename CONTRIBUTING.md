# Contributing

## Running tests

Two entry points run the same checks:

- `python tests/run_all.py` - the canonical CI gate (seven groups, script mode).
- `python -m pytest -q` - standard discovery (44 tests: 38 granular gate tests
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
- A/B the lead set across all six pinned tags before committing a regenerated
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

Further rules, each of which cost an aborted run or a wrong published number:

- A revert helper must **unstage as well as restore** (`git reset -q -- <paths>`).
  Restoring only the worktree leaves `MM` state and the next gated run aborts on a
  dirty tree. Safe recovery: back up worktree *and* index bytes, confirm
  worktree == HEAD after CRLF normalisation, then reset those paths.
- **Name census populations before subtracting.** "flagged writes" and "writes with
  an empty WHERE" are different sets; subtracting one from the other produced a
  wrong count twice. Decompose so the parts sum to the whole, and assert that.
- A disclosure gate on an **existing** file must scan the diff's **added lines**, not
  the whole file. Whole-file scanning blocks legitimate public history (an advisory
  ID cited in an earlier release note) and tempts you to weaken the gate.
- Any script printing model output needs
  `sys.stdout.reconfigure(encoding="utf-8", errors="replace")`; the Windows console
  is cp1252 and a UTF-8 character raises mid-script.
- Invoke long scripts with `python -u` and **verify the log file exists** before
  walking away - a `Tee-Object` pipe can silently fail to attach. For cold runs the
  per-scan output files in the temp dir are the reliable progress meter: a first-ever
  tag read costs ~4 minutes against ~18 seconds warm, so a five-tag old/new A/B run
  cold takes ~25-30 minutes. Never quote warm-only timings for a cold run.
- **Citation count is not citation accuracy.** When reviewing an adjudication, extract
  every `file:line` and check it against the pinned checkout before scoring; count
  only lines that actually contain a write, a gate, or a request/session read.

Further instrument lessons, each of which cost an aborted run:

- Use a **checked git helper** for state-changing commands. A helper that returns
  "" on failure hides errors: a failed `git add` once staged nothing and the run
  continued on a false premise. Raise on nonzero and print stderr.
- After `git mv`, the OLD path is gone from the index. A later
  `git add -- <old> <new> ...` fails the ENTIRE command on the unmatched pathspec.
  Stage with `git add -A -- <paths>` and check the returncode.
- Rewriting a file with bytes identical to its blob can still leave `git status`
  showing ' M' (stat-cache staleness, NOT line endings). Restore with
  `git checkout -- <paths>`; never hand-write blob bytes to "clean" a file.
- `git check-ignore -v` exits 0 when ANY pattern matches, including a negation.
  The authoritative addability test is `git add --dry-run -- <path>`.
- Comparing compiled regex patterns across processes requires PYTHONHASHSEED
  pinned: `sorted(set(...), key=len)` orders equal-length items by hash seed.
  Prove equivalence by matching behaviour over probe strings, not by bytes.
- Build edit anchors AND verification checks from the PRINTED current text, not
  from memory. A check for a literal that was never written reads as a false
  "entry missing" abort.
- `py_compile` generated scripts before running them, so a syntax slip reports
  cleanly instead of dying mid-pipeline.
- A gate must never `continue` past a missing input. Error instead: a skipped
  assertion still prints PASS.
- Parse `git status --porcelain` from RAW output: lines are XY+space+path, so
  slice line[3:] - but never .strip() the whole output first (it eats the leading
  space of the first ' M' line and shifts the slice). `git diff --name-only`
  prints plain paths: .strip() those, never [3:].
- Scope disclosure markers to the artifact's purpose: a name that must not appear
  in narrative docs (a candidate's table) is legitimate public content in a
  vocabulary artifact that lists the shipped config. Exempt shipped-vocabulary
  markers there; keep candidate PATHS blocked everywhere.
- Probe a helper with the input shape its CALLERS use - enumerate call sites
  first. A bracketed array is ONE top-level token, so a token-count assertion on
  it cannot distinguish broken from fixed; the defect lived in bracket-stripped
  bind contents. Verify red/green at verdict level (the fixture), not only on a
  hand-picked micro-input.
- When adding fixtures, bump the README/ROADMAP counts BEFORE running run_all:
  the fixture-count gate cross-checks live docs against labels.json and will
  correctly fail while the two are mid-flight out of sync.
- A controller-lane fixture must satisfy every condition of the lane, not just the
  obvious ones: request key AND persist AND (factory call OR ORM construction) AND
  no guard. A body with only a request read and a persist can never emit a lead, so
  it reads as green for the wrong reason. Mirror a known-working fixture's shape.

- Verify a cited advisory's MECHANISM against its own text, not just that the ID
  exists and mentions the project. An accurate ID attached to a mechanism taken from
  someone else's prose is the same failure class as a fabricated citation.
- Never assert against a JSON key or shape you have not PRINTED. Derive checks from
  the artifact's actual keys; a summary may store a count where you expect a list.
- A measurement-log row derived from git history cannot name its own commit. Commit
  the measurement first, then add the row - otherwise the file is byte-identical and
  nothing stages.
- Display and recon code must never be able to abort a pipeline AFTER writes have
  succeeded. Put fragile formatting after the commit, or make it defensive.
- `gh api -f key=value` implies POST. Use `-X GET -f ...` for queries, and paginate
  with the Link header's opaque cursor, not an advisory ID.
- A bounded sample must self-check by confirming a known member appears. Zero hits
  without that check is not evidence of absence: a date filter that silently fails
  to apply looks exactly like an empty result.
- A runtime guard must be two-sided. A ceiling-only check (>1.5x slower) passes a
  bogus SPEEDUP: an additive per-file cost reported 0.35x because both arms were
  climbing under machine contention. Bound the ratio on both sides and treat a
  large improvement as a broken measurement, not a win.


