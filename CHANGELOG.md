# Changelog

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
