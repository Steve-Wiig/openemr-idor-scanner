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
| Guard-removal re-flag (observed) | 11/11 = 100.0% | [74%, 100%] |

Pre-split (13 tables) and shipped (60 tables) signatures agree because every form in this
family writes a `form_*` table, already covered by the base prefix. Signature breadth is
not the binding constraint here.

**Scope.** This measures recall on one advisory family's explicit write list (12 forms),
at form-directory granularity. It is not scanner-wide recall: families the advisory does
not name, and writes living outside a form's directory, are outside this denominator.

Missed write forms at the pre-fix tag: none. An earlier revision missed one form whose
write is delegated through a wrapper into a legacy ORM entity; recognising that
construction structurally closed it, with no lead-set change at the current tag.

Guard removal is an **observed count**, not a bound. The Wilson interval is the bound on
that proportion. Per-form outcome at `v8_3_0`, each reason established by source inspection.

**All line references below describe mutant copies in which the ownership guard was
artificially removed.** In shipped `v8_5_0` every one of these writes is guarded. Nothing
here describes an unguarded write in a released version.

| Form | Re-flagged | Reason |
|---|---|---|
| aftercare_plan | yes | guard was the only protection |
| clinical_instructions | yes | guard was the only protection |
| dictation | yes | detected once `filter_input` was recognised as a request source |
| gad7 | yes | same cause as dictation |
| misc_billing_options | yes | guard was the only protection |
| phq9 | yes | same cause as dictation |
| reviewofs | yes | same cause as dictation |
| sdoh | yes | same cause as dictation |
| soap | yes | detected once pid normalisation was excluded from the ownership allowlist |
| transfer_summary | yes | guard was the only protection |
| treatment_plan | yes | guard was the only protection |

This section has been corrected three times, and each correction is worth recording.

The first revision attributed all six non-re-flagging forms to a second protection layer.
That was wrong for five of them: the ownership gate did report the mutant's write as
unguarded, but the scan short-circuited before using that result.

The second revision said the identifying value was "obtained outside the file". That was
also wrong. It is read in the file, through `filter_input(INPUT_GET, 'id', ...)` - an idiom
the request-source pattern did not recognise. The superglobals that are present carry
payload field names, which is what made the file look identifier-free.

With those idioms recognised, sensitivity is **11/11 = 100.0%**, Wilson 95% [74%, 100%].

A third correction was needed here. The soap non-re-flag was attributed to a second
protection layer, `applySessionPidToForm`. That was wrong: the method only calls
`set_pid($sessionPid)` and denies when no patient session exists. It never checks that
the form belongs to that patient. `ORDataObject::persist()` builds `INSERT ... SET` over
every column including the primary key and appends `ON DUPLICATE KEY UPDATE`, while
`populate()` loads by `WHERE id = ?`. A foreign form id therefore overwrites the victim
row and re-owns it to the attacker's session pid. Normalising pid is not authorisation,
and the controller allowlist had accepted it as such. Removing it closes the miss.

Three related weaknesses surfaced during the same work and are now fixed: the controller
guard allowlist matched the whole `EncounterFormAccess::` prefix, so a positivity check
counted as an ownership guard; guard coverage did not follow direct-copy aliases; and pid
normalisation was accepted as ownership.
counted as an ownership guard; and guard coverage did not follow direct-copy aliases.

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
`research/validate_temporal.py`. Inputs are required arguments or environment variables.

