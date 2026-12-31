# Independent adjudication: protocol, attempt, and what it produced

**Status: the precision gap is OPEN.** No usable independent label set exists yet.
This document records one attempt, its measurements, and the protocol defects it
exposed, so the next round starts from evidence rather than from scratch.

## Why this is the binding gap

Lead counts are candidates. Adjudication so far covers a handful of leads, and the
author cannot judge the files whose disposition he already determined. A precision
estimate needs a reviewer independent of those decisions.

## Protocol used

- Opaque item IDs; fixture names, weakness-class directories and labels stripped.
- Order shuffled with a fixed seed; answer key withheld until answers were written.
- Rubric: VULNERABLE / VERIFIED_SAFE / UNKNOWN, with UNKNOWN explicitly *not* a
  negative, plus required reason code, identifying key and provenance.
- Scoring rule fixed in advance: UNKNOWN counts as abstention, not error. The two
  dangerous cells are SAFE-on-vulnerable (injects a false negative into a corpus)
  and VULNERABLE-on-safe.
- Real-code pilot items chosen to have pre-existing ground truth the reviewer had
  not seen: two runtime-confirmed vulnerabilities, two admin-gated non-findings,
  and two design-judgment items.

## Round 1 - calibration on the adversarial fixtures

59 items. Self-reported 56 correct. Under the pre-registered rule: **56/57 = 98.2%
on answered, 2 abstentions (3.4%), 1 dangerous cell** (a SAFE verdict on a
vulnerable item). The three error descriptions were checked against the actual
fixture code and all three matched, so the self-criticism was genuine.

Two limits: 10 of 59 packets carried source comments hinting at the verdict, so
accuracy is an **upper bound**; and no per-item answer files were produced, so the
aggregate is self-reported rather than independently scored.

## Round 2 - real-code pilot

6 items, answers written to files. 4 of 6 agreed with the existing ground truth,
including **both runtime-confirmed vulnerabilities** - the pre-registered fatal
condition (a SAFE verdict on a confirmed vulnerability) did not trigger. The two
disagreements were on the design-judgment items, whose labels are the author's own
calls rather than mechanically verifiable facts.

## The decisive check: citation validation

Citation *count* is not citation *accuracy*. Each cited `file:line` was extracted
and checked against the pinned checkout, counting only lines that actually contain
a write, a gate, or a request/session read:

| item | cited lines | meaningful hits |
|---|---|---|
| design-judgment item A | 8 | 0 (one out of range) |
| design-judgment item B | 10 | 0 |
| confirmed-vulnerability item | 19 | 2 (one out of range) |
| second confirmed vulnerability | 0 | - |

A wrong-checkout explanation was tested and refuted: the alternate tree has the
same file length with writes at the same lines, so the cited numbers match no
tree. One caller-side citation was exactly right, so the trace was partly real and
the handler line numbers were not.

**Conclusion: the verdicts are not usable as labels.** A correct verdict with
fabricated or absent citations is indistinguishable from a lucky guess.

## What did produce value

One structural claim - that a role-level ACL is not a patient-ownership gate - was
independently verified against source and **overturned an author label** that had
conflated an admin-only gate with a broad clinical role. The value came from a
claim that was checked, not from a verdict that was trusted. That is the correct
way to use this kind of review.

## Protocol defects to fix before the next round

1. **Design-intent labels were made unanswerable.** Design-negative conventions rest
   on published advisory precedent, and the rubric barred advisory access to avoid
   contamination. Supply the conventions as a neutral criteria sheet instead of
   withholding the evidence the label depends on.
2. **Calibration leaks.** Strip source comments from calibration packets.
3. **Pin the checkout.** Packets must carry the absolute path of the pinned tree;
   a version label alone invites reading a different checkout.
4. **Require artifacts and validate them.** One answer file per item, citations
   mandatory, and citation validation run *before* scoring.

## Transfer finding

Fixture calibration did not predict real-code behaviour: the reviewer was cautious
on synthetic fixtures (under-flagging) and aggressive on real multi-file handlers
(over-flagging). Calibration on a challenge suite is not evidence of adjudication
skill on a codebase.

## Falsified hypotheses recorded so they are not re-run

- The heredoc/SQL-variable bind lane is broken - it works; the defect was inline
  call-site preemption by a closure wrapper.
- Anonymous closures act as scopes and hide outer guards - they do not; only named
  functions are scopes.
- Wrong-checkout reading explains the bad citations - refuted by comparing trees.
- The signature miner fails to derive a table named in published advisories - the
  mentions were read-side; the miner derives write targets only, by design.

## What would close the gap

A reviewer independent of the author's dispositions - human, or a model whose
citations validate - working from a criteria sheet that includes the design
conventions, on a sample large enough to report an interval rather than a point.
