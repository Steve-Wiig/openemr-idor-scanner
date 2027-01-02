# Changelog

## Unreleased (after the v1.13.0 tag)

- The guard-alias last-assignment regex no longer treats `==` or `===` as assignment.
  In analyze()'s guard-scoping block, `\$var\s*=\s*([^;]{0,300});` matched the first `=`
  of a comparison, so a comparison on an alias AFTER its genuine copy (`$alias = $pid;`
  then `if ($alias == $pid) {...}`) stored an RHS beginning `= `, which failed the exact
  `_rhs in alias` match and collapsed guard coverage, over-flagging a genuinely guarded
  write (false positive). The pattern is now
  `\$([a-zA-Z_][a-zA-Z0-9_]*)\s*=(?![=>])\s*([^;]{0,300});`, preserving both capture
  groups. Reproduced before the fix (probe verdict owned True -> False on the same input).
  Three new Class A regression cases: the guarded alias equality case (SAFE, red before /
  green after), a no-guard VULN control that stays FLAGGED (proves no blanket-clear), and
  an order control with the comparison before the copy (SAFE, cleared before and after).
  Adversarial fixture count 75 -> 78.
- ASSIGN_RX no longer treats `==` or `=>` as assignment. The ownership gate's
  assignment pattern matched the first `=` of a comparison, so `$pid == $_SESSION['pid']`
  captured `= $_SESSION['pid']` as the right-hand side and granted `$pid` session
  provenance. A request-derived variable merely compared to a session value was therefore
  trusted, clearing a write actually scoped by request data (false negative). The pattern
  is now `\$(\w+)\s*=(?![=>])\s*([^;{}]{0,300})`, preserving both capture groups and the
  RHS bound; genuine assignments are unchanged. Reproduced before the fix (probe verdict
  owned False -> True on the same input). Two new Class C regression cases lock the
  equality-comparison false negative (VULN) and a genuine session assignment that stays
  cleared before and after (SAFE). Adversarial fixture count 73 -> 75.
- An include-side ownership guard no longer clears a lead. resolve_include_guard
  returns a file-level boolean and never establishes that the guard checks this write's
  identifier or precedes it: a guard on an unrelated variable, and an include placed AFTER
  the write, both suppressed a request-keyed unscoped write. Reproduced before the fix.
  The lead is kept and carries include_guard_unresolved, so the guard is unresolved context
  rather than clearance. In-file guards still clear writes, locked by a SAFE case.
  Deliberate precision trade: a genuinely protective included guard now reports a
  candidate; the path fires zero times across the six pinned tags, so output there is
  byte-identical. Three new regression cases; include resolution needs two files, so the
  adversarial fixture count is unchanged.
- CONTRACT CHANGE, recorded rather than slipped in: an existing case asserted that an
  invoked include guard clears the lead. That encoded the behaviour just removed, so it was
  re-expressed - invoked guard => lead WITH the annotation, guard definition => lead WITHOUT
  it. The pair still proves string-aware blanking distinguishes an invocation from a
  definition, which was its original purpose.
- CONTRIBUTING records that a runtime guard must be two-sided after a ceiling-only check
  passed a contention-driven 0.35x 'speedup'. Gate cases 38, pytest 44.

- Leads now carry every unguarded write and every resolved controller chain. The old
  six-write / three-chain slices were a display limit applied to machine-readable data:
  a seventh write produced identical statement IDs and lead_id, so --baseline reported
  ZERO new leads and SARIF omitted the sink. Reproduced before the fix and locked by a
  gate case. Identity migration: files that were over the cap get a new lead_id, and an
  older baseline reports their previously hidden writes as new once; statement IDs are
  unchanged. Lead counts and file-set hashes are unaffected at all six tags. Cases 38,
  pytest 44.

- Reconciled published prose to the measured artifacts. The v8_6_0 note said four leads
  disappeared; after the request-bag handoff gate the measured transition is three
  (one verified remediation, two coverage losses), with the fourth returning because it
  had been a detector gap. The note now says so rather than quietly changing the number.
  Also fixed a stale '8 candidates' beside the measured 9, and a surviving 'five-tag'
  phrase in the measurement log after the matrix grew to six.

- Remeasure after the coverage counters: all six tags identical in counts and
  lead-file-set hashes; the pin advances because src/ changed. Reporting is additive,
  so no published figure moves.

- Every scan now reports its coverage denominators: files passing each gate, write
  statements seen, how many sit in files that fail the reach gate and are therefore
  never analysed, dynamic-table writes that are never emitted, and guarded/unguarded/
  truncated-WHERE counts from the ownership lane. Reporting only - no detection
  decision reads them, and leads are unchanged at all six tags. The separate census
  now shares the detector's write pattern (verified to count identically on every file
  of two tags before switching), so the two cannot drift. Limits documented: an upper
  bound on considered surface, not a recall estimate; unguarded counts precede
  include-guard clearance and the six-per-lead display cap. Gate case locks the
  counters on a four-file controlled tree. Cases 37, pytest 43.

- Corpus source scope measured. A November 2026 census of unreviewed global-database
  advisories (5090 entries scanned) found 124 mentioning OpenEMR; every one carries a CVE
  already in the corpus, and our own advisory was published earlier in all 124 cases. They
  are later unreviewed mirrors under different GHSA IDs, not new findings. Admitting them
  changes no published number: zero novel-to-known flips, zero vocabulary delta, pre-split
  population unchanged. Recommendation recorded: keep the repository-scoped source, since
  unreviewed text is unvetted and would be mined into the shipped vocabulary. The corpus is
  unchanged and the scope decision stays with the owner.
- An earlier bounded probe reported zero hits from 2500 rows; its self-check failed and
  revealed the date filter had not applied as assumed. CONTRIBUTING now requires a bounded
  sample to self-check, because an unapplied filter looks exactly like an empty result.

- Corrected a published citation. The README described GHSA-wq2w-mvp4-xrqr as a
  case-variant bypass; its text describes request parameters named Pid_Equals,
  Pid_GreaterThan or Pid_In overriding a query's patient criterion, and says nothing
  about case or sensitivity. The mechanism had been taken from a review's prose and
  accepted after verifying only that the ID exists. Wording now matches the advisory.
- Corpus verified CURRENT, not stale: a fresh authenticated fetch returned the same
  333 published IDs, zero withdrawn, and re-scanning all six tags gave identical lead
  sets and known/novel splits. docs/REPRODUCIBILITY.md now records the corpus scope:
  it is the repository's own advisory listing, its 12 dateless items are local and
  must be preserved, and unreviewed global-database advisories are a different
  population that can be published yet absent - so 'novel' is corpus-relative.
  Admitting those entries is an open decision, not a silent change.
- CONTRIBUTING records five more instrument lessons, including verifying a cited
  mechanism against source text and never letting display code abort after writes.

- Remeasure after the bag-handoff gate: matrix 47/48/32/31/31/28 leads, novel
  14/15/4/3/3/3 unchanged at every tag. Temporal counts reconciled to measurement:
  additionally-cleared at v8_4_1 2 -> 1, persisting-named 8 -> 9; strong 14, triage 20
  and union 32 unchanged with identical path sets. The reclassified file was never
  remediated at that tag - its request read changed idiom while its write stayed
  identical - so the earlier clearance was detector blindness. Second measured
  instance of that class; the README caveat records both. The coverage doc's
  parameter-gate column was remeasured with the widened gate; its other columns are
  gate-independent and verified unchanged.

- Param gate: a whole request-bag handoff now opens the gate. An endpoint that passes
  the query/request bag onward reads no identifier key in its own file, so the keyed
  pattern missed it and the file was never analysed - a confirmed false negative on a
  previously filed candidate at the newest tag, where the unscoped write survives
  verbatim. Analysis bypassing the gate returned identical unguarded writes at both
  tags, so the param gate was the ONLY blocker. Bag accessors are unchanged and still
  require an identifier key. Precision cost stated: on a handoff the keys are not
  visible, so the gate cannot require them; the ownership lane's fail-closed write-key
  treatment is the safety net. Measured: +1 lead at v8_4_1 and v8_5_0, +2 at v8_6_0, no
  removals at any of the six tags. Three fixtures lock handoff-flagged, handoff-guarded
  and accessor-with-non-identifier-key. Fixtures 73.
- The shift also corrects a temporal label: one file counted as cleared at v8_4_1 was
  never remediated there - its request read migrated to a two-step bag read while its
  write stayed identical. It moves to the persisting-named set; counts are reconciled
  in the following remeasure commit.

- Write-surface coverage is measured and reproducible: research/measure_coverage.py
  counts files passing each gate and write statements inside/outside the reach gate.
  docs/COVERAGE.md publishes it (66.2% -> 68.4% of writes outside reach) with its limits
  stated: an upper bound from a regex census, NOT a recall estimate. The committed script
  was verified to reproduce the exploratory probe's counts exactly before publishing.

- Validation matrix extended to v8_6_0 (26 leads / 3 novel / 23 known) against the
  PINNED corpus, so only the scanned tag changed; the five prior tags are identical.
  Of the four leads that disappeared, ONE is a verified ownership-guard addition and
  THREE are detector coverage losses - request reads relocated into a request DTO and
  SQL construction into helper/service classes outside the reach gate, writes unchanged.
  The README states this under the row so a falling lead count is not read as fixes.
- Fingerprint harness: the measurement pin now records the last commit that changed
  src/, not HEAD. Regenerating after a docs-only commit previously moved the pin onto a
  commit that did not change detection, which the pin gate then (correctly) rejected.
  Missing history fails closed rather than stamping an empty pin.
- Temporal-split harness defaults, mini-corpus expectations and the recall benchmark's
  persist tag are deliberately unchanged: separate populations.

- Both detection lanes now resolve the shipped signature config through one shared
  locator, and the controller lane derives its request-key vocabulary lazily instead
  of at import. In a non-editable install the controller lane previously stayed on its
  5 base keys while the SQL lane resolved the full config - a silently narrower lane
  in the same process, demonstrated with a flat-layout probe. Vocabulary construction
  is unchanged per lane (own base keys; length-descending sort only when a config was
  found). Locked by a gate case that probes the installed-like layout. Cases 36,
  pytest 42.
- Runtime of the namesake-resolution change measured by the documented method
  (discarded warm-up, then 5 alternating old/new pairs, medians): old 20.1s, new 20.6s,
  1.03x at v8_5_0, outputs identical. The single-run A/B figure of 1.39x was noise;
  per-run spread reached 27.2s/34.0s, which is why one run is not a measurement.

- Controller index reliability: build_index records EVERY same-name class
  definition (sorted, deterministic) and resolution fails closed across them, so a
  guarded namesake can no longer mask an unguarded one; the old first-wins setdefault
  over unsorted rglob also made resolution filesystem-order-dependent. Index read
  failures are accounted and merged into stats.read_errors, so --fail-on-read-errors
  gates an incomplete index. Two regression cases (fail-closed across namesakes;
  all-guarded clears) and a gate case lock both. Cases 35, pytest 41.

- Gates string-awareness, two more sites: _split_args now delegates string
  skipping to the escape-aware walker (an escaped quote closed a string early
  and merged the remaining bind args), and _func_spans uses the string/heredoc-
  aware walker (a string brace truncated body blanking, leaving an uninvoked
  include-guard definition visible and suppressing a real lead). Paired fixtures
  for the splitter; two registered regression cases for include resolution
  (definition must flag, invoked still clears). The _func_spans cap rises
  20000 -> 200000 with the walker. Fixtures 70.

- Controller lane string-awareness: method bodies and class spans now use the
  proven string/heredoc-aware walker, and handler comment-stripping delegates to
  the fixed gates.strip_comments. A brace inside a string closed bodies/spans
  early and a URL in a string erased the call chain - three false-negative
  sources, each locked by paired VULN/SAFE fixtures (62 -> 68). The body cap
  rises 20000 -> 200000 with the walker. Duplicate-class resolution and index
  read-failure accounting are confirmed defects handled in follow-up commits.

- Evidence wording tightened: SECURITY.md and the README now say remediation
  timing, not 'patched upstream'; the temporal-pin sentence points at the new
  docs/MEASUREMENTS.md, derived from the fingerprint file's own git history, so
  the remeasure claim is verifiable from a clone. Validation gains an explicit
  'what this does not tell you' box; Limitations gains authorization-logic flaws
  (a guard that executes but checks the wrong thing) as an out-of-scope class.

- Signature provenance: config/signature_provenance.json maps every shipped table
  and parameter to its contributing published advisories, with input hashes; the
  doc states the audit result honestly - 58/60 tables and 49/50 params re-derive
  mechanically, 3 entries are flagged as non-public provenance at this snapshot
  (owner decision pending), and 3 derivable tables remain excluded by the earlier
  disclosure scrub (restoration is a measured change; names kept local).
  research/check_signature_provenance.py gates config/pin/doc consistency in CI
  and re-derivation deltas locally. Tick-only (mention, not write) attestation is
  labeled per entry. Base vocabulary is recorded as non-advisory.

- Gate fix: check_pins() now fails when the shipped signature config is missing
  instead of skipping the config_sha256 comparison. A scanner on fallback prefixes
  is not the measured scanner. Locked by a gate case with three controls against
  the real function (correct passes, mismatch fails, missing fails). This closes
  the adjacent silent-skip finding recorded with the fixture-count fix.

- Gate fix: check_fixture_count() now errors on a missing gated document instead
  of `continue`. The old skip silently dropped the assertion and still printed
  PASS, so deleting README or ROADMAP (even via git rm) hollowed out the gate
  invisibly. Unconditional missing-is-error, so a committed deletion fails too.
  Locked by a gate case running four negative controls against the real function
  on a controlled tree (33 cases, 39 pytest).
- Recorded, not changed: check_pins() skips the config_sha256 comparison when
  the shipped config file is absent - the same silent-skip class, flagged for a
  separate decision.
- CONTRIBUTING records seven more instrument lessons: checked git calls, the
  git-mv pathspec trap, stat-stale ' M' files, check-ignore -v negation matches,
  PYTHONHASHSEED for pattern comparisons, anchors from printed text, py_compile
  pre-checks, and never skipping a missing gate input.

- BUILD_REPORT.md moved to docs/archive/BUILD_REPORT.md with a banner stating it is an internal
  build log that cannot be reproduced from the public tree. Archived rather than
  deleted: it records an experiment whose headline result was withdrawn.
  The fingerprint gate no longer count-asserts against it - a frozen document must
  not be gated against a growing fixture count. README and ROADMAP already carry
  equivalent live assertions, verified by negative control, so no coverage is lost.
- Recorded while doing the above: check_fixture_count() skips a missing document
  with `continue`, so deleting a gated doc silently removes its assertion and still
  prints PASS. Left unchanged here (out of scope for this task) and flagged for a
  separate decision.
- tests/adversarial_test.py checked: NOT a duplicate of tests/adversarial/run.py.
  It is the pytest bridge, named *_test.py so run_all's test_*.py glob does not run
  the suite twice. No change made.

- Import-time side effects removed from the scanner: config loading moves to
  load_config() returning a frozen Config, threaded explicitly into scan() and
  verdict(); the global statement is gone. `import scan` is silent and a gate case
  locks it. PREFIXES/PARAM_RX resolve lazily so existing callers keep the full
  derived vocabulary; the missing-config warning is emitted by main() only.
- Recorded while verifying the above: the parameter regex is built from a set
  sorted by length, so equal-length alternatives are ordered by per-process hash
  seed and the compiled pattern is not byte-stable across runs. Pre-existing,
  semantically neutral (verified by matching behaviour across seeds), unchanged
  here; comparisons of the pattern must pin PYTHONHASHSEED.

- CI hardening: third-party actions pinned to full commit SHAs resolved from the
  upstream tags (version kept as a comment), an explicit adversarial-fixtures step
  so failures are named in the log, and a comment recording why the editable
  install must precede any scanning step. Triggers and matrix unchanged.

- `--fail-on-read-errors` exits 3 when `stats.read_errors` is nonempty, so a broken
  checkout cannot pass CI on exit 0. Checked after the lead gates (1/2 win).
  Default behaviour unchanged. Regression case uses a directory named trap.php so
  it runs on Windows without a chmod skip; the case registry is now locked against
  a defined-but-unregistered case silently never running.

- SECURITY.md now states the published-scope exception (remediation-cleared records
  only) and research/check_published_scope.py gates the published list against a pin
  measured from the temporal harness. Wired into CI. The script name needed a
  .gitignore exception: the check_*.py scratch rule otherwise ignores it.

- Session-encounter conservatism verified rather than assumed: the setter stores
  the supplied value without establishing patient ownership on the non-zero path,
  so refusing to treat a session encounter as an ownership anchor is correct by
  design. ROADMAP no longer lists it as unverified. No detector change.

- CONTRIBUTING records six more edit-script rules learned the hard way: revert
  helpers must unstage as well as restore, census populations must be named before
  subtracting, disclosure gates scan added lines rather than whole files, model
  output needs a UTF-8 stdout, long runs need -u plus a verified log, and citation
  count is not citation accuracy.

- Independent-adjudication protocol and one measured attempt recorded in
  docs/ADJUDICATION.md: calibration under a pre-registered scoring rule, a real-code
  pilot, and citation validation that rejected the labels. One author label was
  overturned by a verified structural claim. The precision gap remains open; four
  protocol defects and four falsified hypotheses are recorded.

- WHERE extraction merges adjacent SQL literals: PHP concatenation split one
  statement across literals, so extraction stopped at the closing quote and a
  patient-scoped write read as unscoped when a request-supplied key shared the
  WHERE. Confirmed false-positive source, reproduced with superglobals alone.
  Three fixtures (one SAFE, two VULN) lock it.
  Measured across five tags: no lead change, no write-count change, no
  classification flip; 8 writes at v8_5_0 gained an accurate WHERE fragment where
  the reason was previously empty. Those writes get new statement IDs (the ID The previously documented 8-write UPDATE/DELETE residual is resolved: the
  residual list is now empty, not merely re-counted.
  hashes the WHERE), so a pre-fix baseline reports them as new - see the
  migration note in docs/OUTPUT_SCHEMA.md.

## v1.13 - stable statement IDs, CI gates, harness-in-CI (2026-12-31)

- `where_truncated` on write objects: marks a WHERE fragment known incomplete
  (SQL assembled with `.=` appends, or extraction capped at 400 chars), so an empty fragment produced by those causes is marked rather than
  asserted. Measured at v8_5_0: 24 of 70 reported writes have an empty WHERE fragment. 6 are
  flagged; 10 are INSERT/REPLACE, which have no WHERE by design; 8 UPDATE/DELETE
  remain unflagged. The annotation is partial, not a closed gap. Metadata
  only - not part of the statement ID, and detection is unchanged (per-write
  A/B across five tags). The 80-char display cut is deliberately not flagged.

- Synthetic temporal mini-corpus: CI now exercises research/validate_temporal.py
  end to end (run_all seven groups, pytest 34). Tag names reuse the harness's
  hardcoded semantic roles; the naming smell is documented in the corpus README.
- README restructured: install/usage and the lead example now precede the
  validation section; content preserved (header, line-count and JSON-block checks).

- CI gate: `--fail-on-leads` (exit 1 on any lead) and `--baseline` (exit 1 only on
  NEW leads, compared by statement ID so line drift is a no-op). Default exit 0
  still means only that the scan completed. A schema-1.0 baseline is rejected with
  exit 2. `--sarif` writes SARIF 2.1.0 at level=warning with the statement ID in
  partialFingerprints. Six gate cases cover the diff semantics and the exit codes.

- Test-gate fix: the `__main__` guard in tests/test_gates.py sat above later
  additions, so run_all (script mode) silently ran a subset of the @case tests
  while pytest ran them all. The guard now sits at the end and a registry-lock
  case fails if any @case is defined below it. Five schema-2 cases that had been
  skipped by the canonical gate now execute.

- Schema 2.0: unguarded writes are named objects with stable statement IDs
  (file + table + verb + normalised WHERE + occurrence ordinal; line is
  display-only). Leads carry a lead_id. The per-lead write cap and every other
  emission expression are preserved unchanged; a per-write A/B across five tags
  verifies the change is serialization-only.

- Pytest integration: 16 granular gate tests plus script bridges for the other
  suites (21 collected tests). tests/run_all.py remains the canonical gate; the
  adversarial bridge is named *_test.py so pytest discovers it without run_all
  running the suite twice. CI runs both entry points; a dev extra installs pytest.

## v1.12 - parsing correctness, request-object support, reproducible validation (2026-12-31)

- DATED architecture decision for PHP parsing recorded in ROADMAP (decision date
  2027-01-31, explicit options + adoption criteria + default), replacing the
  open-ended 'out of scope'. Next-lanes precision list reconciled to the classes
  now handled. CONTRIBUTING.md and issue templates added (fixture dual-gate rule,
  re-measure protocol, disclosure gate).

- Per-file records for the 14 remediation-cleared temporal labels published in
  `docs/TEMPORAL_LABELS.md`: write, guard location, still-clear check, and computed
  advisory attribution for the three named files. The other eleven are attributed
  to the v8_3_0 remediation wave by timing, not by advisory naming.

- Request-object identifier support: the parameter gate and taint tracking now
  recognise `->query->`/`->request->` bag accessors (getString/getInt/getBoolean/
  get/all), the idiom OpenEMR is migrating to. `idor_features` imports REQUEST_RX
  from the gate instead of keeping a superglobals-only copy, removing a drift
  site exposed by the new overwrite fixture. Restores one known lead
  (fax_dispatch.php, named in GHSA-4jx6-jjc9-34rj) at v8_3_0/v8_4_1/v8_5_0 that
  had vanished by idiom migration rather than remediation; novel counts and all
  temporal-harness counts are unchanged. Bare `$request->get()` and keys outside
  the advisory-derived vocabulary remain documented gaps. Suite 59/59.

- Closure wrappers no longer preempt bind extraction for variable-assigned SQL:
  an enclosing call whose first argument is a closure literal is a wrapper, not
  a SQL call; accepting it lost the binds and blocked the SQL-variable fallback,
  over-flagging guarded writes inside transaction wrappers. Paired fixtures keep
  the unguarded case flagged with restored binds. No lead change across five tags.

- QueryUtils::sqlInsert own-record recognition: the own-record INSERT rule
  matched only bare `sqlInsert` assignments, so a `QueryUtils::sqlInsert` result
  read as unowned and over-flagged. Paired fixtures keep a request-pid addForm
  and an unscoped UPDATE flagged. No lead change across five tags.

- Innermost enclosing call-site selection for bind extraction: a wrapper such
  as `QueryUtils::inTransaction(function () { ... })` previously supplied its own
  single argument as the bind array for an inner write, losing the real binds
  and preventing an ownership guard from attaching to the write key. Three
  fixtures (one SAFE, two VULN) lock the behaviour; no lead change across five
  tags.

- Limitations section restructured: three documented false-positive
  classes (session-derived pids, server-generated insert ids, direct aliasing)
  are now listed as handled, since the gate recognises them correctly.
  Remaining limitations are split into scope-only (correct behaviour, out of
  scope) and detection-direction gaps (writes not recognised at all).


- Temporal-validation inputs are rebuildable from public sources
  (`research/build_inputs.py`); the harness prints every published count, and
  rebuilt inputs reproduce the originals on stdout, summary counts and per-file
  label lists. See `docs/REPRODUCIBILITY.md`.
- `strip_comments` no longer blanks string literals or heredoc bodies. A URL inside
  a string previously erased the rest of its line, deleting a following parameter
  read and making an unguarded write invisible. Third string-blind helper closed
  after `_split_args` and `_balanced`; two VULN fixtures plus one SAFE fixture whose
  only write is genuinely commented out. No lead change across five tags.
- Runtime measurement method documented: warm-cache medians of alternating runs.
  A cold-disk first read is far slower and must not be compared against a warm run.

The v1.11 entry below describes the v1.11.0 tag as shipped; its fixture count is not
retroactively edited.

## v1.11 - detection correctness, coverage honesty, packaging

Detector fixes, each locked by paired fixtures and A/B'd across five tags:

- Heredoc-aware argument splitting: an inline `sqlInsert(<<<SQL ... SQL, [binds])`
  call no longer loses its bind array to commas inside the heredoc body. One false
  positive removed.
- `$_COOKIE` / `INPUT_COOKIE` recognised as request sources, closing a latent false
  negative (a cookie-overwritten session pid read as trusted) and a parameter-gate
  blind spot (cookie-only endpoints never analysed). No lead change.
- `_balanced` ignores delimiters inside strings and heredoc bodies. No lead change.
- Own-record INSERTs whose server-generated id is registered to the session patient
  via `addForm` are cleared. INSERT-only and statement-scoped, so an unscoped UPDATE
  in the same file still flags. One false positive removed at three tags.

Coverage honesty:

- Unreadable files are reported in `stats.read_errors` and warned on stderr instead
  of being silently skipped and indistinguishable from cleared.
- The advisory fetcher fails closed on a partial or empty corpus (exit 3) unless
  `--allow-partial`, which writes a `.meta.json` sidecar.
- Source-version substitution during corpus building is recorded and warned.
- `is_known` rejects bare-filename suffix patterns.
- A missing signature config warns loudly instead of silently using base prefixes.

Tests: 44 adversarial fixtures, 16 direct gate unit tests, network-free fetcher
tests. Six test groups, all CI-enforced.

Packaging: `pyproject.toml` with `openemr-idor-scan` / `openemr-idor-fetch` entry
points (editable install); CI matrix on Python 3.12 and 3.13.

Docs: threat model, measured runtime, a real lead example, exit-code contract, a
triage disposition taxonomy, an explicit recall scope limit, and reconciliation of
the withdrawn validation claims.

## v1.10 - correctness and evidence

Detector correctness fixes, each reproduced as a failing fixture first:

- INSERT column-to-bind ownership mapping; bracket-aware bind-array resolution.
- Guard-argument overlap scoped to the write key, not the whole statement.
- Explicit ownership-method allowlist in the controller lane (a positivity check
  is not an ownership guard); class-scoped method resolution.
- Legacy ORM entity construction recognised via ancestry to the ORM base.
- Target-relative directory exclusion; include-guard definitions no longer count
  as protection.

Measurement and process:

- Held-out recall benchmark added (docs/RECALL.md), with per-form guard-removal
  evidence and stated limits.
- CI discovers every test file; lead-set fingerprint gate enforces the published
  matrix.
- Local filesystem defaults removed from research scripts; inputs are now
  environment variables or required arguments.

## Earlier development history

- v1.7 guard-scoping improvements (guard dominance, variable overlap, call-site arg extraction) corrected 2 false labels from the prior count and surfaced 1 new cross-patient IDOR (handled via private disclosure). The independent sample is now 18 TP with improved accuracy. (historical count; the pooled 18-TP claim was later withdrawn - see README validation)
- v1.8 adds Class C flow-provenance fixtures and makes request-derived taint dominate trusted provenance (fail-closed). Adversarial suite now 7/7; the live v8_5_0 lead set and the 18-label temporal sample are unchanged. (historical count; the pooled 18-TP claim was later withdrawn - see README validation)
- v1.9 adds Class B positional-bind fixtures and makes the scoped ownership check position-aware (only the patient-scoping WHERE bind must be trusted). Adversarial suite now 11/11; the live v8_5_0 lead set and the 18-label temporal sample are unchanged. (historical count; the pooled 18-TP claim was later withdrawn - see README validation)
- Path B complete: adversarial regression suite now covers Classes A-E (19 at Path B; 36 at v1.10 after later correctness passes), all passing and gated in CI. Classes D and E confirmed no detector gap; fixtures added as regression tests.
