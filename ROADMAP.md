# Roadmap

## Current state (v1.11): IDOR detection + adversarial hardening

Focused and validated. Advisory-derived signatures, a provenance-aware ownership
gate, and cross-version remediation tracking. Held-out temporal-split validation: 13 strong independent labels (cleared at v8_3_0),
2 additional at v8_4_1, 9 persisting-named candidates, 20 in triage queue. Path B adversarial hardening complete: 47 regression fixtures (19 at Path B, expanded by later correctness passes)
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

- Precision: teach the gate session-derived pid/encounter and server-generated insert
  ids to clear documented false positives, measured on the live corpus before claiming.
- AST-only limitations: aliasing, include-chain guards, conditional guards, dynamic
  tables (require PHP AST; documented, not regex-patched).
- Disclosure: file the banked cross-patient IDOR advisory.
- ML ranking: remains deferred until tens of runtime-confirmed labels exist.

## How to add a class

1. Build the detector.
2. Adjudicate a held-out sample (not the tuning corpus).
3. Report measured precision.
4. Only then claim the class in the README.