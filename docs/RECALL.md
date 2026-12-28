# Recall benchmark

The scanner previously published a precision figure on a selected subset and no recall
figure at all. This document supplies a recall measurement with its confidence interval
and its limits.

## Method

Ground truth is the explicit `Read:` / `Write:` lists in advisory `GHSA-3mg9-27fw-m9j6`,
published 2026-08-18. Signatures are derived only from advisories published before
2026-07-01, so this advisory postdates the split and the detector was never told about
these forms. That makes the recall **held-out** with respect to signature derivation.

The frozen detector runs at `v8_2_0` (pre-fix, positives) and `v8_3_0`
(patched, negatives). Granularity is the **form directory**: a form's write may live in a
sibling class file reached from its save handler, so a file-level match would score
delegated writes as misses.

## Results

| Metric | Result | Wilson 95% |
|---|---|---|
| Held-out recall, pre-split signatures | 12/12 = 100.0% | [76%, 100%] |
| Recall, shipped signatures (not held-out) | 12/12 = 100.0% | [76%, 100%] |
| Remediation clearance at patched tag | 11/12 | [65%, 99%] |
| Guard-removal re-flag (observed) | 5/11 = 45.5% | [21%, 72%] |

Pre-split (13 tables) and shipped (60 tables) signatures agree because every form in this
family writes a `form_*` table, already covered by the base prefix. Signature breadth is
not the binding constraint here.

Missed write forms at the pre-fix tag: none. An earlier revision missed one form whose
write is delegated through a wrapper into a legacy ORM entity; recognising that
construction structurally closed it, with no lead-set change at the current tag.

Guard removal is an **observed count**, not a bound. The Wilson interval is the bound on
that proportion. Per-form outcome, each reason established by source inspection:

**All line references below describe mutant copies in which the ownership guard was
artificially removed.** In shipped `v8_5_0` every one of these writes is guarded: each
`save.php` carries `EncounterFormAccess::assertFormBelongsToSessionPatient` and the gate
reports zero unguarded writes. Nothing in this table describes an unguarded write in a
released version. The experiment measures detector sensitivity to guard removal, not the
security state of any release.

| Form | Re-flagged | Reason |
|---|---|---|
| aftercare_plan | yes | guard was the only protection |
| clinical_instructions | yes | guard was the only protection |
| misc_billing_options | yes | guard was the only protection |
| transfer_summary | yes | guard was the only protection |
| treatment_plan | yes | guard was the only protection |
| soap | no | genuine second layer: `applySessionPidToForm` binds the session pid (`C_FormSOAP.class.php:80`) |
| dictation | no | **detector miss** - in the mutant the write at `save.php:45` is unguarded; the file-level param gate rejects the file |
| gad7 | no | **detector miss** - `save.php:55`, same cause |
| phq9 | no | **detector miss** - `save.php:51`, same cause |
| reviewofs | no | **detector miss** - `save.php:49`, same cause |
| sdoh | no | **detector miss** - `save.php:67`, same cause |

An earlier revision of this document attributed all six non-re-flagging forms to a second
protection layer. That was wrong for five of them. In those five the ownership gate
correctly reports the mutant's write as unguarded, but the scan short-circuits earlier: the endpoint
file contains no request key from the recognised identifier list, because the identifying
value is obtained outside the file. The request superglobals that are present carry payload
field names, not identifiers.

The honest reading is therefore 5/11 observed sensitivity, with five failures attributable
to one named limitation rather than to defence in depth. Closing that limitation would give
10/11, and it is the clearest next correctness target.

A related weakness surfaced by the same inspection: the controller lane's guard allowlist
matches the whole `EncounterFormAccess::` prefix, so a positivity check such as
`requirePositiveFormId` is treated as an ownership guard. That is a separate false-negative
risk and is not yet fixed.

## Limits

- **One advisory, one vulnerability family.** n=12 encounter-form write handlers, which is
  the class this detector was designed for. This is within-family recall, not general IDOR
  recall. The interval width reflects the sample size.
- **Form-directory granularity is generous** relative to write-level scoring.
- **Held-out applies to signature derivation, not the whole process.** Regression fixtures
  were developed with awareness of the broader advisory corpus.
- **Extraction only sees path-like tokens.** Advisory entries naming a service method rather
  than a file (for example a `Class::method` reference in the read list) are not captured at
  all, so the denominator covers file-addressable handlers only. This is a known undercount,
  not a verified absence.
- **Read-list forms are not a false-positive measure.** Those directories also contain write
  handlers, so flagging them is not evidence of a false positive.

## Persistence at the patched tag

1 form(s) remain flagged at `v8_3_0` and 1 at `v8_5_0`. Source review attributes this to sibling
handlers in the same directory that were migrated in a later release rather than in the
advisory's fix wave. Specific paths are withheld here and retained in the local benchmark
output; they are not part of the published advisory.

## Reproduce

```
python research/recall_benchmark.py --out output/recall_benchmark.local.json
```

Requires local tag checkouts and the schema/ownership tables used by
`research/validate_temporal.py`. Default paths are the author's rig.

