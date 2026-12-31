# Roadmap

## Current state (v1.13): IDOR detection + adversarial hardening

Focused and validated. Advisory-derived signatures, a provenance-aware ownership
gate, and cross-version remediation tracking. Held-out temporal-split validation: 14 strong independent labels (cleared at v8_3_0),
2 additional at v8_4_1, 8 persisting-named candidates, 20 in triage queue. Path B adversarial hardening complete: 68 regression fixtures (19 at Path B, expanded by later correctness passes)
across Classes A-E, all passing and gated in CI; correctness fixes landed for guard
scoping (A), positional binding (B), and flow provenance (C). One additional
cross-patient IDOR surfaced by the stricter analysis is handled via private
disclosure.

## Guiding principle

Detection is cheap; validation is the bottleneck. A new vulnerability class is only
claimed once it has measured precision on adjudicated leads - not before. The IDOR
scanner is credible because it reproduces known remediation and has a confirmed
finding, not because it asserts capability.

## Candidate classes (each gated on validation)

### SQL injection
Taint-to-query without parameterization. OpenEMR is largely parameterized and legacy
interpolation is mostly escaped, so naive detection floods false positives. Requires
a precision study on adjudicated leads before being claimed.

### Cross-site scripting (XSS)
Taint-to-output without escaping. Needs context-aware analysis (HTML vs JS vs
attribute); high false-positive risk without it.

### Broken access control (beyond IDOR)
Missing ACL on sensitive endpoints. Overlaps with IDOR detection; needs careful
scoping to avoid double-counting.

### CSRF
Note: the OpenEMR session cookie is SameSite=Strict, so a missing token is generally
not cross-site exploitable in modern browsers. This would be defense-in-depth
hardening, not a vulnerability class - flagged honestly as such.

## ML ranking

Deferred. A similarity phase was measured to add zero recall and removed. A learned
ranker needs enough runtime-confirmed labels (tens, not one) to validate against.
Until then, transparent gate-based detection is more honest than a decorative model.

## Next lanes (post Path B)

- Precision: session-pid tracing, own-record INSERTs (including QueryUtils::sqlInsert),
  direct-copy aliasing, request-object bag reads, and wrapper bind extraction are
  handled and fixture-locked. Remaining conservative flags are deliberate:
  EncounterSessionUtil::getEncounter (verified: the session-encounter setter stores the supplied value without
  establishing patient ownership on the non-zero path, so a session encounter is
  not an ownership anchor - the same set-only pattern as a pid setter that merely
  writes the session value), interprocedural aliasing, conditional guards, and
  include-chain guard propagation.
- Disclosure: per-file records are published only for the remediation-cleared set
  (docs/TEMPORAL_LABELS.md). Persisting candidates and the triage queue stay local
  pending upstream remediation.
- ML ranking: remains deferred until tens of runtime-confirmed labels exist.

## Architecture decision: PHP parsing (AST assist)

Status: DECISION SCHEDULED, not yet made. Owner: Steve. Decision date: 2027-01-31.

The regex gate is flow-insensitive, and three independent reviewers rank a real PHP
parser as the top remaining gap. An open-ended "out of scope" reads as unfinished;
this is a dated decision with explicit options and criteria.

Options:
- A. AST-assist lane (tree-sitter-php, or nikic/PHP-Parser via subprocess), scoped
  initially to the two measured failure families: multi-line `.=` SQL assembly and
  cross-variable aliasing. The regex gate stays the fast first pass; the AST lane
  re-analyses only its candidates.
- B. Permanent wontfix for the regex lane; the documented limitations stand and AST
  work remains a separate research track.

Adoption criteria for A (all must hold on the five pinned tags):
- removes >=1 confirmed false-positive class OR closes >=1 confirmed false-negative
  class, each locked by a paired fixture;
- introduces no new false positives on the adversarial suite;
- warm-cache alternating-median runtime <=1.5x the regex-only scanner;
- lead-set delta fully attributed per file before any count is published.

Default if no pilot is run by the decision date: B, recorded here with the date.
An AST-assist lane would also feed the write-level key_source provenance features
for the deferred ML ranker, so A is compatible with the ML investment, not a
replacement for it.

## How to add a class

1. Build the detector.
2. Adjudicate a held-out sample (not the tuning corpus).
3. Report measured precision.
4. Only then claim the class in the README.