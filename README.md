# OpenEMR IDOR Scanner

Static analysis for Insecure Direct Object Reference (IDOR) patterns in OpenEMR.

## Responsible use

This tool is for OpenEMR maintainers and authorised researchers triaging their own
checkouts. Its output is a list of **candidates**, not verdicts: every lead needs
human review before it is treated as a vulnerability. Do not run it against systems
you are not authorised to assess. Suspected OpenEMR vulnerabilities belong in the
project's private advisory process, not in issues here; see `SECURITY.md` for
reporting and for what this repository publishes.

## What it does

- Mines GitHub Security Advisories for recurring vulnerability patterns

- Derives detection signatures (write-target tables, taint-source parameters) from advisory text, validated against the real database schema

- Flags cross-patient writes whose WHERE key is not bound to a trusted identifier

- Tracks remediation across version tags without being told where fixes landed

**Who it is for.** A maintainer triaging a release, or a researcher auditing an OpenEMR
checkout for cross-patient writes. It assumes an authenticated user who can reach the
endpoint and supply an identifier; it asks whether that identifier can address another
patient's record. It is write-side only - read-side IDOR is not covered.

## What it does not do

- **Not a precision claim at scale.** Adjudication so far covers a handful of leads.
  See `docs/ADJUDICATION.md` for the protocol, one measured attempt, and why its
  labels were rejected.

- **Not a substitute for review.** It surfaces candidates; a human decides.

- **Not complete.** Caller-side guards, dynamic dispatch, and some include paths are invisible to it.

- **Not every endpoint.** The reach gate requires an include of `globals.php`; endpoints that bootstrap differently are not scanned. Files that cannot be read are reported in `stats.read_errors`, never treated as cleared.

## Quick Start

```bash

pip install -e ".[dev]"   # supported: resolves the shipped signature config
# or: pip install -r requirements.txt   (then run python src/scan.py)

python src/fetch_advisories.py --output advisories.json

python src/scan.py --target /path/to/openemr --advisories advisories.json --output output/leads.json

```

Use `--token <GitHub PAT>` (or set `GITHUB_TOKEN`) on the fetch step for the full advisory corpus; unauthenticated requests are rate-limited and return a partial set.

`--known-vulns` optionally takes a JSON list of already-reported file paths to label. `--signatures` overrides the shipped signature config.

A full tree is a single pass: **4350 PHP files in 19s** measured on the
`v8_5_0` checkout (Python 3.14.0, one core, warm cache). Runtimes vary with disk and CPU. The figure is a warm-cache median of alternating
runs; the first read of a tree from cold disk took about five minutes on this rig.
A single timed run is not a reliable comparison - an early cold-vs-warm comparison
here looked like a 19x speedup and was purely I/O cache state.

### What a lead looks like

Scanning a one-file synthetic target produces:

```json
{
  "schema_version": "2.0",
  "leads": [
    {
      "file": "save.php",
      "known": false,
      "method": "regex",
      "unguarded": [
        {
          "id": "9ae351e5c3924da5",
          "table": "form_vitals",
          "line": 4,
          "verb": "UPDATE",
          "bind_source": "inline-call",
          "bind_vars": [
            "id"
          ],
          "where": "id = ?",
          "where_truncated": false
        }
      ],
      "lead_id": "44f36f48361679b8"
    }
  ],
  "stats": {
    "files_considered": 1,
    "files_scanned": 1,
    "read_errors": []
  }
}
```

`unguarded` entries are named write objects (`table`, `line`, `verb`, `bind_source`,
`bind_vars`, `where`) with a stable `id` derived from file, table, verb and
normalised WHERE. Line numbers are display-only, so baselines survive line drift.
Here the WHERE key `id` is request-derived, so the write is not owned. `bind_source` is
`inline-call` (binds in the same call), `var:<name>` (SQL held in a variable), or `none`.
`stats.read_errors` lists files that could not be read - those were **not** scanned and
must not be read as cleared. See `docs/OUTPUT_SCHEMA.md` for every field and
`docs/TRIAGE.md` for how to work a lead queue.

### Exit codes

| Command | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| `src/scan.py` | scan completed - **leads may still be present**; inspect `leads` | gate tripped: new leads vs `--baseline`, or any lead with `--fail-on-leads` | target not found / invalid argument | unreadable files present (`--fail-on-read-errors`) |
| `src/fetch_advisories.py` | complete corpus | - | request or response error | partial or empty corpus (unless `--allow-partial`) |
| `tests/run_all.py` | all test groups passed | - | - | - |

By default `scan.py` does not use the exit code to signal findings; the opt-in gates below do. A CI job that treats exit 0 as
"no IDORs" is wrong; assert on the `leads` array instead.

### CI gate

Exit 0 means the scan completed, not that the tree is clean. Three opt-in gates make
it usable in CI without wrapper code:

```bash
python src/scan.py --target <checkout> --advisories advisories.json \
    --output leads.json --fail-on-leads          # exit 1 if any lead
python src/scan.py --target <checkout> --advisories advisories.json \
    --output leads.json --baseline prior.json    # exit 1 only on NEW leads
python src/scan.py --target <checkout> --advisories advisories.json \
    --output leads.json --sarif leads.sarif      # SARIF 2.1.0 for code scanning
python src/scan.py --target <checkout> --advisories advisories.json \
    --output leads.json --fail-on-read-errors   # exit 3 if any file unreadable
```

`--baseline` compares **statement IDs**, so line-number drift is a no-op; a lead
that gains a previously unseen write counts as new. The baseline must be schema
2.0 (a 1.0 file has no verb, so its IDs cannot be recomputed) and is rejected with
exit 2 otherwise. When both gates are given, `--baseline` wins. `--fail-on-read-errors` is checked last: it exits 3 only
when no lead gate already exited 1 or 2, so a checkout with unreadable files
cannot pass silently. SARIF results are
`level: warning` with the statement ID in `partialFingerprints` - candidates for
triage, not confirmed vulnerabilities.

## Validation

> **What this does not tell you.** The strong labels are selected by remediation
> timing, which favors true positives by construction. This is not a precision
> estimate, and the triage queue remains unadjudicated.


The derivation of the shipped vocabulary from published advisory text - including
its flagged exceptions - is mapped entry by entry in `docs/SIGNATURE_PROVENANCE.md`
and gated in CI.


### Remediation tracking (out-of-sample)

Signatures are derived from **published** advisory text only. Lead counts depend on the
scanner revision, the signature configuration, and the advisory corpus used for known-path
labelling, so every measurement below is pinned to those inputs.

Measured at scanner `63c15b8`, configuration 60 tables / 50 parameters, advisory corpus
345 published advisories:

| Tag | Leads | Novel | Known |
|---|---|---|---|
| v7_0_4 | 47 | 14 | 33 |
| v8_2_0 | 48 | 15 | 33 |
| v8_3_0 | 32 | 4 | 28 |
| v8_4_1 | 31 | 3 | 28 |
| v8_5_0 | 31 | 3 | 28 |
| v8_6_0 | 28 | 3 | 25 |

Tag checkouts (detached, clean):

| Tag | Commit |
|---|---|
| v7_0_4 | 466c4a32aa |
| v8_2_0 | 6125a2fd80 |
| v8_3_0 | ebb62eb303 |
| v8_4_1 | a43edad9ea |
| v8_5_0 | c1b2b8bcbe |
| v8_6_0 | 0900a6230f |

**Reading the v8_6_0 row.** Three leads present at v8_5_0 are absent at v8_6_0. Only
**one** is a verified remediation (an ownership guard was added). The other **two**
are detector coverage losses, not fixes: request identifier reads moved into a request
DTO, and SQL construction moved into helper/service classes that fail the reach gate.
In each of those two the write itself survives unchanged. A fourth lead was
initially counted here as well; it returned once the request-bag handoff gate landed,
so it was a detector gap rather than a disappearance. A shrinking lead count is
therefore not a remediation signal on its own - see `docs/COVERAGE.md` for the measured
trend and `docs/MEASUREMENTS.md` for the runs. The corpus was held at its pinned hash
for this row, so only the scanned tag changed.


The cliff at v8_3_0 matches a known large-scale remediation wave. One known lead in that drop was not remediation: its identifier read
migrated from a superglobal to the request-object idiom at v8_3_0 and the
parameter gate stopped seeing it. Request-object support restores that lead
at v8_3_0 and later, and the published matrix includes it. Lead counts across
revisions are therefore not a pure remediation signal. The forms that disappear
A second instance was measured later: another file's apparent clearance was a
request-read idiom change, not a fix, and it returned to the persisting set once the
gate could see that idiom.
there are exactly the ones that advisory names. The detector was not told where the fixes landed.

Earlier revisions of this table reported different counts. They are not comparable: the
detector's guard-scoping rules were tightened after the first measurement, and the public
signature set is derived from published advisories only. Counts from different scanner
revisions or configurations should not be compared directly.

### Adjudication at v8_5_0

Three novel candidates were manually adjudicated: one confirmed true positive (reproduced at runtime against a local install and reported privately to the maintainers), two dismissed - one gated by a module ACL, one cross-patient by design.

"Novel" means the path is not named in the advisory corpus used for labelling. As advisories
are published, previously-novel paths become known, so the membership of this set changes over
time even when the count does not. Adjudications are recorded per path, not per count.

**This is a sample of three. It is not a precision estimate.** Specific file paths and reproduction steps for the unpatched finding are withheld pending upstream remediation.

### Held-out temporal-split validation (first independent sample)

To break the circular-evaluation problem, signatures were derived ONLY from advisories published before 2026-07-01 (83 advisories), then the frozen detector scanned tags released after that date.

**What the harness prints:**

The harness produces four lists with different evidentiary standards:

- **14 strong independent labels** (v8_2_0 leads not named in pre-split advisories, cleared by v8_3_0 remediation)
- **1 additional at v8_4_1** (cleared later but not at v8_3_0)
- **9 weak candidates** (named in post-split advisories, persisting unfixed at v8_5_0)
- **20 triage queue** (leads not named in post-split advisories, requiring manual/rig adjudication)

These are different quantities. The 14 are confirmed by remediation timing. The 9 are candidates that persist unfixed; counting them as confirmed assumes the verdict the validation was supposed to produce. The 20 require additional evidence not in the committed artifacts.

**Per-file adjudication records are not published.** Specific file paths and reproduction steps for unpatched findings are withheld pending upstream remediation. The harness output is saved in `output/harness_runs.local/` (gitignored) for local verification.

Caveats:

- Family-specific sample (the form-IDOR patterns the pre-split signatures cover), not arbitrary code.
- Pre-split signatures are narrow (13 tables / 8 params vs 60/50 from the full corpus), so recall is correspondingly lower.
- The criterion selects for true positives by construction: any detector change that suppresses a lead at v8_3_0 creates a TP. This is a selected statistic, not a precision estimate.
- Wilson intervals are not reported because the denominator is not a random sample and the numerator pools different evidentiary standards.

Reproduce from public sources (no private inputs required):

```bash
python src/fetch_advisories.py --output advisories.json
git clone https://github.com/openemr/openemr openemr-src
git -C openemr-src checkout c1b2b8bcbe
python research/build_inputs.py --checkout openemr-src --schema-out tables.txt --ownership-out ownership.tsv
python research/validate_temporal.py --advisories advisories.json --schema tables.txt --ownership ownership.tsv --revisions-dir ./revisions --summary-json summary.json
```

`GITHUB_TOKEN` is needed for the full advisory corpus; an unauthenticated fetch
fails closed. `c1b2b8bcbe` is the pinned `v8_5_0` commit from the table above.
`--revisions-dir` must hold one checkout per tag, named `v8_2_0`, `v8_3_0`,
`v8_4_1`, `v8_5_0`, `v8_6_0`, each at its pinned commit. See `docs/REPRODUCIBILITY.md`
for the measured equivalence between rebuilt and original inputs.



These counts moved by one when the own-record INSERT rule landed: a lead that had
persisted at the patched tag solely because of that false positive is now correctly
cleared, so it moved from the persisting-candidate list to the remediation-cleared
list. The harness prints every count above; none is taken from a separate script.

Two pins appear in this repository and they measure different things. The matrix
above is pinned to the scanner that produced the lead counts. The temporal table in
`docs/TEMPORAL_LABELS.md` carries its own pin: the scanner at which the harness
derived the strong-label set. Later scanner changes were A/B-remeasured with identical lead sets at all five
pinned tags (`docs/MEASUREMENTS.md` records the runs), so that pin is intentionally
older rather than stale.

Per-file records for these 14 labels - the write, the guard that cleared it, and
advisory attribution where one exists - are published in `docs/TEMPORAL_LABELS.md`.

### Regression suite

73 labeled PHP fixtures across five weakness classes, all passing and enforced in CI
(tests/adversarial/run.py exits nonzero on any mismatch):

- Class A: guard scoping (guard must precede and cover the write key).
- Class B: positional binding (only the patient-scoping WHERE bind must be trusted).
- Class C: flow provenance (request-derived taint dominates trusted provenance).
- Class D: controller/class-method resolution (inheritance walk, fail-closed). Fixtures 02, 03 contain inline SQL and are flagged by the SQL ownership lane before controller resolution, so Class D is not purely controller-lane coverage.
- Class E: parsing edges (comments stripped, heredoc SQL detected, string mentions inert).

Classes D and E confirmed no detector gap; their fixtures are regression tests, not
bug reproductions. **These were adjudicated during tuning and are not a held-out set.**
They guard against regressions; they are not evidence of generalization.

## Limitations

### Detector limitations (regex-based)

- **SQL assembled by multi-line concatenation.** When a statement is built with
  successive `.=` appends, WHERE extraction stops at the first statement terminator
  and the write is reported with an empty WHERE fragment. The lead is still emitted
  (fail-closed), but the stated reason is imprecise: an unscoped `WHERE id = ?` can be
  reported as "no WHERE" rather than as an untrusted key.
  Such writes now carry `where_truncated: true`, so an empty fragment is not read
  as evidence that the write is unscoped.

The ownership gate is regex-based and flow-insensitive by design. The
following classes are handled (the gate recognises them correctly):

- Session-derived identifiers from `PatientSessionUtil::getPid`, `$_SESSION['pid']`,
  and the superglobal session accessors are traced to trusted provenance and
  do not cause over-flagging of `WHERE pid = ?` bound writes.
- Server-generated insert ids (`sqlInsert` return values, `addForm` ids) are
  recognised when the new record is registered to the session patient, so
  create-then-update flows on the same request's record do not over-flag.
- Direct copies of session variables (`$p = $pid;` when `$pid` is session-bound)
  are traced to trusted provenance.

- Request-object bag reads (`$request->query->getString('id')`,
  `$request->request->getInt('form_pid')`, ...) are recognised as request sources
  by both the parameter gate and taint tracking, including overwrites of a
  session-bound variable.

The following classes are recognised limitations:

- `EncounterSessionUtil::getEncounter` is session-derived but the upstream
  `set_encounter` setter stores the supplied encounter without establishing patient
  ownership on the non-zero path (verified by reading the class),
  so encounter-scoped writes are still flagged conservatively.
- Cross-variable aliasing through a function return value is not traced
  interprocedurally; only direct copies within the same function are followed.
- Include-chain guard propagation, conditional guard execution, and dynamic
  table names require PHP AST / data-flow analysis and are out of scope for
  the regex gate.
- An ownership guard found in an included file no longer clears a lead: it is
  file-level evidence, not proof about the specific write. Such leads carry
  `include_guard_unresolved` instead. In-file guards still clear writes.
- Module ACL checks (`AclMain::aclCheckForm`) are not ownership guards; a
  write may be ACL-gated yet still flagged if no ownership predicate is
  recognized. This is correct by design: ACL is authorization to the path,
  not evidence the row belongs to the session patient.
- Dynamic table names are not recognised as writes at all. This is a
  detection-direction gap, not only a scope limitation: some writes are
  never emitted as leads.

- Identifier reads through a bare `$request->get()` (no query/request bag) are
  not recognised, and identifier keys that never appear in advisory text are
  outside the vocabulary by design; a file whose only identifier key is outside
  it is not analysed. The vocabulary is not hand-extended.

These known limitations yield false positives (and, for dynamic tables, false
negatives) that are adjudicated manually and never auto-suppressed.

- Circular evaluation: the regression suite was tuned against the same corpus used for detection.

- Controller coverage gaps: static calls, injected objects, call_user_func routing, caller-side guards.

- Include resolution does not follow $srcdir-prefixed paths.

- No ML ranking. A similarity phase was measured to add zero recall; a learned ranker needs more confirmed labels than currently exist.

- Authorization-logic flaws are out of scope: a guard that executes but checks
  the wrong thing (ACL-vs-ownership conflation, parameter-name variants that slip past a guard) reads as protection. The provenance model
  asks where an identifier came from, not whether the guard's logic is sound. A published
  advisory documents a portal document API where request parameters named
  `Pid_Equals`, `Pid_GreaterThan` or `Pid_In` override the query's patient
  criterion (GHSA-wq2w-mvp4-xrqr); that class is invisible to this scanner.

- The reach gate's coverage is measured, not just described: 66.2% then 68.4% of
  write statements sit in files that fail it, and that share is rising. See
  `docs/COVERAGE.md`. It is an upper bound on reachable surface, not a recall
  estimate.

- The advisory corpus is the repository's own security-advisory listing, not every
  public advisory mentioning OpenEMR. A published unreviewed entry in GitHub's
  global database can be absent from it - the one cited above is. "Novel" is
  relative to this corpus, not a claim that no advisory exists.

## Architecture

1. **Reach gate** - is this an authenticated web endpoint?

2. **Parameter gate** - does it read a controllable identifier?

3. **Provenance gate** - classify each WHERE binding as session-derived, request-derived, row-derived, or own-record

4. **Ownership gate** - accept the write if the WHERE key is trusted, or a pid predicate is session-bound, or an ownership guard is in scope

The ownership gate models two valid paths: a session-bound pid predicate, and a WHERE keyed by a trusted identifier (e.g. a server-generated id from a record the request just created). Conflating these produces false positives on create-then-update flows.

## Status

v1.13 (see CHANGELOG.md). Core scanner runnable; signature derivation reproducible via research/. Held-out validation is minimal - see Validation. Planned vulnerability classes are in ROADMAP.md, each gated on validation before being claimed.

**What the measurement pin means.** "Measured at scanner `<sha>`" records the commit whose
detector produced the published counts. The fingerprint's dirty check is limited to `src/`,
so a docs- or CI-only commit legitimately leaves the pin at an earlier SHA; any change under
`src/` requires a remeasure. `research/lead_fingerprint.py --check` verifies the matrix, the
config hash and the pin, and with `--revisions-dir`/`--advisories` it re-hashes the lead sets.

## Security

If you find a vulnerability in OpenEMR, report it to the OpenEMR maintainers through their private advisory process. See SECURITY.md.

## License

MIT
