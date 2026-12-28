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
| Guard-removal re-flag (lower bound) | 5/11 | [21%, 72%] |

Pre-split (13 tables) and shipped (60 tables) signatures agree because every form in this
family writes a `form_*` table, already covered by the base prefix. Signature breadth is
not the binding constraint here.

Missed write forms at the pre-fix tag: none. An earlier revision missed one form whose
write is delegated through a wrapper into a legacy ORM entity; recognising that
construction structurally closed it, with no lead-set change at the current tag.

Guard removal is a **lower bound** on sensitivity: a form with a second protection layer
(for example a session-bound ownership predicate) stays cleared after the guard is
stripped, which is correct behaviour rather than insensitivity.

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

