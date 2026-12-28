# OpenEMR IDOR Scanner

Static analysis for Insecure Direct Object Reference (IDOR) patterns in OpenEMR.

## What it does

- Mines GitHub Security Advisories for recurring vulnerability patterns

- Derives detection signatures (write-target tables, taint-source parameters) from advisory text, validated against the real database schema

- Flags cross-patient writes whose WHERE key is not bound to a trusted identifier

- Tracks remediation across version tags without being told where fixes landed

## What it does not do

- **Not a precision claim at scale.** Adjudication so far covers a handful of leads.

- **Not a substitute for review.** It surfaces candidates; a human decides.

- **Not complete.** Caller-side guards, dynamic dispatch, and some include paths are invisible to it.

## Validation

### Remediation tracking (out-of-sample)

Signatures are derived from **published** advisory text only. Lead counts depend on the
scanner revision, the signature configuration, and the advisory corpus used for known-path
labelling, so every measurement below is pinned to those inputs.

Measured at scanner `7d218ae`, configuration 60 tables / 50 parameters, advisory corpus
345 published advisories:

| Tag | Leads | Novel | Known |
|---|---|---|---|
| v7_0_4 | 47 | 14 | 33 |
| v8_2_0 | 47 | 15 | 32 |
| v8_3_0 | 30 | 4 | 26 |
| v8_4_1 | 28 | 3 | 25 |
| v8_5_0 | 28 | 3 | 25 |

Tag checkouts (detached, clean):

| Tag | Commit |
|---|---|
| v7_0_4 | 466c4a32aa |
| v8_2_0 | 6125a2fd80 |
| v8_3_0 | ebb62eb303 |
| v8_4_1 | a43edad9ea |
| v8_5_0 | c1b2b8bcbe |

The cliff at v8_3_0 matches a known large-scale remediation wave. The forms that disappear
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

To break the circular-evaluation problem, signatures were derived ONLY from advisories published before 2026-07-01 (83 advisories), then the frozen detector scanned tags released after that date. A lead is an independent true positive if it is detected in v8_2_0, is NOT named in any pre-split advisory, and is either (a) cleared by the v8_3_0 remediation or (b) named in a post-split advisory and still present at v8_5_0.

**Result: 18 independently confirmed true positives, 0 false positives among independently adjudicated leads. Wilson 95% CI [82%, 100%], n=18.**

Caveats, stated plainly:

- Family-specific sample (the form-IDOR patterns the pre-split signatures cover), not arbitrary code.

- This is the independently-adjudicable subset; about 8 leads remain pending manual/rig adjudication.

- Pre-split signatures are narrow (13 tables / 8 params vs 66/50 from the full corpus), so recall is correspondingly lower; this measures precision on what the narrow detector catches.

- 9 of the 18 are wave-attributed (confirmed by the 8.3.0 remediation timing); 1 (eye_mag SpectacleRx) was added via v8_4_1 broadening with a diff-verified guard addition; 2 are advisory-named and cleared; 6 are advisory-named and persist unfixed.

- Broadening to v8_4_1 also surfaced history_sdoh_health_concerns.php, but a guard-density diff (v8_2_0 vs v8_4_1) showed no guard change, so it was excluded as a detection artifact.

- v1.7 guard-scoping improvements (guard dominance, variable overlap, call-site arg extraction) corrected 2 false labels from the prior count and surfaced 1 new cross-patient IDOR (handled via private disclosure). The independent sample is now 18 TP with improved accuracy.

- v1.8 adds Class C flow-provenance fixtures and makes request-derived taint dominate trusted provenance (fail-closed). Adversarial suite now 7/7; the live v8_5_0 lead set and the 18-label temporal sample are unchanged.

- v1.9 adds Class B positional-bind fixtures and makes the scoped ownership check position-aware (only the patient-scoping WHERE bind must be trusted). Adversarial suite now 11/11; the live v8_5_0 lead set and the 18-label temporal sample are unchanged.
- Path B complete: adversarial regression suite now covers Classes A-E (19 at Path B, 27 after later correctness passes), all passing and gated in CI. Classes D and E confirmed no detector gap; fixtures added as regression tests.

Selection caveat: the independence rule (not named in pre-split advisories + cleared by a post-split fix) selects FOR true positives. Design-negative false positives (e.g. admin-only functions) tend to be advisory-named and thus excluded. Two admin/super FPs (procedure_order delete handlers) were adjudicated but fall in pre_paths and are excluded from the independent count. The 100% is therefore on a TP-favoring sample, not a random one.

Reproduce: `research/validate_temporal.py --split 2026-07-01` (requires OpenEMR tag checkouts and the advisory corpus).

### Regression suite

27 labeled PHP fixtures (19 at Path B, expanded by later correctness passes) across five weakness classes, all passing and enforced in CI
(tests/adversarial/run.py exits nonzero on any mismatch):

- Class A: guard scoping (guard must precede and cover the write key).
- Class B: positional binding (only the patient-scoping WHERE bind must be trusted).
- Class C: flow provenance (request-derived taint dominates trusted provenance).
- Class D: controller/class-method resolution (inheritance walk, fail-closed).
- Class E: parsing edges (comments stripped, heredoc SQL detected, string mentions inert).

Classes D and E confirmed no detector gap; their fixtures are regression tests, not
bug reproductions. **These were adjudicated during tuning and are not a held-out set.**
They guard against regressions; they are not evidence of generalization.

## Limitations

### Detector limitations (regex-based)

The ownership gate is regex-based and flow-insensitive by design. Known limitations
are documented rather than patched:

- Session-derived identifiers (PatientSessionUtil::getPid, the session pid superglobal,
  EncounterSessionUtil::getEncounter) are not always traced to a trusted source, so
  writes scoped by WHERE pid = ? bound to a session variable can be over-flagged.
- Server-generated insert ids (sqlInsert results, addForm ids) are treated as
  potentially tainted write keys even though they are server-created and patient-bound.
- Module ACL checks (AclMain::aclCheckForm) are not ownership guards; a write may be
  ACL-gated yet still flagged if no ownership predicate is recognized.
- Cross-variable aliasing, include-chain guard propagation, conditional guard
  execution, and dynamic table names require PHP AST / data-flow analysis and are out
  of scope for the regex gate.

These yield false positives on safe patterns (e.g. session-pid-scoped form writes);
they are adjudicated manually and never auto-suppressed.

- Circular evaluation: the regression suite was tuned against the same corpus used for detection.

- Controller coverage gaps: static calls, injected objects, call_user_func routing, caller-side guards.

- Include resolution does not follow $srcdir-prefixed paths.

- No ML ranking. A similarity phase was measured to add zero recall; a learned ranker needs more confirmed labels than currently exist.

## Architecture

1. **Reach gate** - is this an authenticated web endpoint?

2. **Parameter gate** - does it read a controllable identifier?

3. **Provenance gate** - classify each WHERE binding as session-derived, request-derived, row-derived, or own-record

4. **Ownership gate** - accept the write if the WHERE key is trusted, or a pid predicate is session-bound, or an ownership guard is in scope

The ownership gate models two valid paths: a session-bound pid predicate, and a WHERE keyed by a trusted identifier (e.g. a server-generated id from a record the request just created). Conflating these produces false positives on create-then-update flows.

## Quick Start

```bash

pip install -r requirements.txt

python src/fetch_advisories.py --output advisories.json

python src/scan.py --target /path/to/openemr --advisories advisories.json --output output/leads.json

```

Use `--token <GitHub PAT>` (or set `GITHUB_TOKEN`) on the fetch step for the full advisory corpus; unauthenticated requests are rate-limited and return a partial set.

`--known-vulns` optionally takes a JSON list of already-reported file paths to label. `--signatures` overrides the shipped signature config.

## Status

v1.0. Core scanner runnable; signature derivation reproducible via research/. Held-out validation is minimal - see Validation. Planned vulnerability classes are in ROADMAP.md, each gated on validation before being claimed.

## Security

If you find a vulnerability in OpenEMR, report it to the OpenEMR maintainers through their private advisory process. See SECURITY.md.

## License

MIT
