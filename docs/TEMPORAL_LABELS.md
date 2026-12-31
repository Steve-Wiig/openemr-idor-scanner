# The 14 remediation-cleared temporal labels

Per-file records for the strong-label set of the temporal-split validation.
Measured at scanner `16a1ad0` with pre-split signatures (13 tables / 8 parameters,
split 2026-07-01) against the pinned tag commits listed in the README.

## Criterion

A strong label is a file that (1) the scanner flags at `v8_2_0` using only
advisories published before 2026-07-01, (2) is not named in any pre-split
advisory, and (3) is absent from the lead set at `v8_3_0`. The criterion is
**remediation timing, not advisory naming**: 11 of the 14 were patched in the
v8_3_0 wave without being individually named in any advisory. Only the three
files with a computed attribution below carry one.

## Records

| File | Lane | Write at v8_2_0 | Ownership guard at v8_3_0 | Clear at v8_5_0 | Named in post-split advisory |
|---|---|---|---|---|---|
| `interface/forms/aftercare_plan/save.php` | regex | `form_aftercare_plan` L86, `id = ?` | `L42` (added) | yes (2 guarded writes) | — |
| `interface/forms/clinic_note/view.php` | regex | `form_clinic_note` L54, `id = ?` | `L47` (added) | yes (2 guarded writes) | GHSA-vg2c-fqwf-37gx (2026-12-09) |
| `interface/forms/clinical_instructions/save.php` | regex | `form_clinical_instructions` L44, `id = ?` | `L42` (added) | yes (2 guarded writes) | — |
| `interface/forms/dictation/save.php` | regex | `form_dictation` L38, `id=?` | `L38` (added) | yes (1 guarded writes) | — |
| `interface/forms/misc_billing_options/save.php` | regex | `form_misc_billing_options` L144, `id = ?` | `L69` (added) | yes (2 guarded writes) | — |
| `interface/forms/phq9/save.php` | regex | `form_phq9` L44, `id=?` | `L39` (added) | yes (1 guarded writes) | — |
| `interface/forms/physical_exam/new.php` | regex | `form_physical_exam` L111, `forms_id = ?` | `L116` (added) | yes (2 guarded writes) | — |
| `interface/forms/prior_auth/save.php` | controller | controller chain (SQL in form class) | `C_FormPriorAuth.class.php:49` (added) | yes (no controller lead) | — |
| `interface/forms/reviewofs/save.php` | regex | `form_reviewofs` L42, `id=?` | `L41` (added) | yes (1 guarded writes) | — |
| `interface/forms/ros/save.php` | controller | controller chain (SQL in form class) | `C_FormROS.class.php:54` (added) | yes (no controller lead) | — |
| `interface/forms/sdoh/save.php` | regex | `form_sdoh` L59, `id=?` | `L63` (added) | yes (1 guarded writes) | — |
| `interface/forms/soap/save.php` | controller | controller chain (SQL in form class) | `C_FormSOAP.class.php:53` (added) | yes (no controller lead) | GHSA-3mg9-27fw-m9j6 (2026-08-18) |
| `interface/forms/transfer_summary/save.php` | regex | `form_transfer_summary` L79, `id = ?` | `L42` (added) | yes (2 guarded writes) | GHSA-pm2v-5p99-37p2 (2026-08-18) |
| `interface/forms/treatment_plan/save.php` | regex | `form_treatment_plan` L85, `id = ?` | `L42` (added) | yes (2 guarded writes) | — |

All guards are `EncounterFormAccess::assertFormBelongsToSessionPatient`. For
controller-lane rows the guard lives in the sibling form class, which is where
that lane resolves the write.

## What this is and is not

- **Is**: detector-flagged writes at v8_2_0 whose files received an ownership
  guard at v8_3_0, verified per row above, still cleared at v8_5_0.
- **Is not**: runtime confirmation. No claim of 14 independently reproduced
  vulnerabilities is made.
- **Selected statistic**: any detector change that suppresses a lead at v8_3_0
  creates a label by construction. This set cannot estimate scanner-wide
  precision.

## Historical measurement note

Before request-object identifier support landed, the scanner cleared one of
these files (`physical_exam/new.php`) because its identifier read migrated from
`$_GET['id']` to `$request->query->getString('id')` and the parameter gate
stopped analysing the file - the upstream guard was present but not recognised.
The three controller-lane rows were initially probed with the SQL-lane verdict
function, the wrong instrument for a controller lead; their clearance is
verified here in the controller lane. At the measured revision all 14 clear
through recognised ownership guards.

## Reproducing

```bash
python research/validate_temporal.py --advisories advisories.json \
    --schema tables.txt --ownership ownership.tsv \
    --revisions-dir ./revisions --summary-json summary.json --include-paths
```

`--include-paths` prints the per-file lists locally. The strong list matches
this table. Inputs are rebuildable from public sources; see
`docs/REPRODUCIBILITY.md`.

These paths are published because every file was patched upstream at v8_3_0.
Per-file records for persisting candidates and the triage queue remain
unpublished pending upstream remediation.
