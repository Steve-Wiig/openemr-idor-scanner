# Signature provenance

The shipped detection vocabulary (`config/advisory_signatures.json`) is derived
from published advisory text by a mechanical pipeline: mine write-target tables
and identifier parameters (`research/mine_signatures.py` semantics), validate
against the schema, keep ownership-keyed and prefix-covered tables
(`refine`/`final` semantics). The embedded functions in
`research/validate_temporal.py` are used for re-derivation; their constants were
verified equal to the standalone scripts. Only advisories with a `published_at`
date are mined - the disclosure guard drops dateless drafts.

**This document makes the claim auditable, including its exceptions.** The full
entry-to-advisory mapping is `config/signature_provenance.json`, pinned to the
corpus, schema and ownership inputs by hash. At the pinned snapshot
(333 published advisories):

- **58 of 60 tables** and **49 of 50 parameters** re-derive mechanically and are
  attributed below to at least one published advisory each.
- **3 entries are flagged exceptions** whose provenance at this snapshot is NOT
  published text. They are listed explicitly rather than silently attributed.
- **3 tables** are derivable from published text but excluded from the shipped
  config by an earlier disclosure scrub whose rationale has since changed
  (upstream published advisories naming them). Restoring them changes the lead
  set and is a measured decision pending the owner; their names are kept local.

Attestation lanes: `write` = the advisory text contains a write statement against
the table; `tick` = the table appears only as a backticked mention. Tick-only
attestation is weaker evidence and is labeled per entry (13 tables).

Base vocabulary (prefixes and the base parameter list in `src/scan.py`) is NOT
advisory-derived; it is the scanner's built-in floor and is recorded as such in
the pin.

## Verification

- CI: `python research/check_signature_provenance.py` - shipped config, pin and
  this document must agree; every non-flagged entry needs a valid public GHSA.
- Local: `python research/check_signature_provenance.py --rederive --advisories
  <corpus> --schema <tables> --ownership <tsv>` - re-runs the pipeline on the
  published subset and requires the deltas to equal the documented ones.
- Trust model: the pin is measured locally with inputs CI does not have; CI
  verifies consistency. Editing pin and doc together is a reviewed change this
  gate cannot catch - the same model as the published-scope gate.

## Flagged exceptions (owner decision pending)

| Entry | Status |
|---|---|
| `lbf_data` | mined only from an unpublished draft corpus item; removal is a measured change |
| `patient_history` | mined only from an unpublished draft corpus item; removal is a measured change |
| `uuid` | sole attestation is a non-public advisory; removal is a measured change |

No source identifiers are published for these entries. Until the owner decides,
the honest claim is: derived from published text **except the flagged entries**.

## Tables

| Table | Lane | Public advisories |
|---|---|---|
| `amc_misc_data` | tick | 1 (GHSA-r2qw-47qj-8xjm) |
| `api_log` | tick | 1 (GHSA-mmpx-wj9w-pxqw) |
| `ar_activity` | tick+write | 1 (GHSA-525m-fch5-vqqm) |
| `ar_session` | write | 1 (GHSA-525m-fch5-vqqm) |
| `audit_master` | tick+write | 5 (GHSA-32cq-gh7x-jpqw, ...) |
| `billing` | write | 9 (GHSA-32cq-gh7x-jpqw, ...) |
| `ccda` | write | 1 (GHSA-r79c-4hf6-fgp3) |
| `clinical_plans` | tick | 2 (GHSA-752v-x6m4-6cf8, ...) |
| `clinical_rules` | tick | 2 (GHSA-752v-x6m4-6cf8, ...) |
| `clinical_rules_log` | write | 4 (GHSA-32cq-gh7x-jpqw, ...) |
| `direct_message_log` | tick | 1 (GHSA-vf9m-wg38-vcc2) |
| `documents` | write | 5 (GHSA-7h7v-29jv-527v, ...) |
| `drug_sales` | tick+write | 2 (GHSA-hp8p-h8g8-xmg3, ...) |
| `employer_data` | tick | 1 (GHSA-cwpg-qv34-gx8x) |
| `extended_log` | write | 1 (GHSA-2vmh-4qqj-x6wr) |
| `form_clinical_notes` | write | 1 (GHSA-rm4j-gxwp-qh48) |
| `form_encounter` | tick+write | 11 (GHSA-32cq-gh7x-jpqw, ...) |
| `form_eye_acuity` | write | 1 (GHSA-xwjf-6q28-9vj7) |
| `form_eye_antseg` | tick+write | 2 (GHSA-5c4j-hvj6-pff6, ...) |
| `form_eye_base` | write | 1 (GHSA-xwjf-6q28-9vj7) |
| `form_eye_biometrics` | write | 1 (GHSA-xwjf-6q28-9vj7) |
| `form_eye_external` | write | 1 (GHSA-xwjf-6q28-9vj7) |
| `form_eye_hpi` | write | 1 (GHSA-xwjf-6q28-9vj7) |
| `form_eye_locking` | write | 1 (GHSA-xwjf-6q28-9vj7) |
| `form_eye_mag_impplan` | tick | 1 (GHSA-9fj3-9cr2-24p8) |
| `form_eye_mag_orders` | tick+write | 2 (GHSA-jwvx-828p-m5hq, ...) |
| `form_eye_neuro` | write | 1 (GHSA-xwjf-6q28-9vj7) |
| `form_eye_postseg` | write | 1 (GHSA-xwjf-6q28-9vj7) |
| `form_eye_refraction` | write | 1 (GHSA-xwjf-6q28-9vj7) |
| `form_eye_ros` | write | 1 (GHSA-xwjf-6q28-9vj7) |
| `form_eye_vitals` | write | 1 (GHSA-xwjf-6q28-9vj7) |
| `form_history_sdoh_health_concerns` | write | 1 (GHSA-chp5-67xc-rmq9) |
| `form_observation` | write | 1 (GHSA-qv6p-57wj-w55p) |
| `form_soap` | tick+write | 1 (GHSA-jf26-6rhx-xw6m) |
| `form_vitals` | tick | 1 (GHSA-h9rv-wxcp-x85f) |
| `history_data` | tick+write | 2 (GHSA-cwpg-qv34-gx8x, ...) |
| `insurance_data` | tick | 6 (GHSA-3h5w-672p-v4m9, ...) |
| `issue_encounter` | tick | 1 (GHSA-52fh-mqq2-wmh9) |
| `lbf_data` | FLAGGED | draft provenance - see below |
| `lbt_data` | tick+write | 4 (GHSA-32cq-gh7x-jpqw, ...) |
| `lists` | write | 8 (GHSA-32cq-gh7x-jpqw, ...) |
| `lists_touch` | tick+write | 1 (GHSA-924r-c6jp-67px) |
| `notes` | write | 1 (GHSA-m4cw-vx96-p6fj) |
| `notification_log` | tick | 1 (GHSA-r973-h5cq-35rc) |
| `onetime_auth` | tick+write | 1 (GHSA-xg3m-9pfq-c8r6) |
| `onsite_documents` | tick+write | 11 (GHSA-32cq-gh7x-jpqw, ...) |
| `onsite_portal_activity` | tick+write | 14 (GHSA-32cq-gh7x-jpqw, ...) |
| `onsite_signatures` | tick+write | 2 (GHSA-w9w5-7x6h-657q, ...) |
| `patient_access_onsite` | tick+write | 10 (GHSA-32cq-gh7x-jpqw, ...) |
| `patient_data` | tick+write | 42 (GHSA-32cq-gh7x-jpqw, ...) |
| `patient_history` | FLAGGED | draft provenance - see below |
| `patient_reminders` | tick | 2 (GHSA-6h9j-m5w9-8938, ...) |
| `patient_tracker` | write | 1 (GHSA-2984-qxv9-6r62) |
| `pnotes` | write | 2 (GHSA-j467-662w-jwvj, ...) |
| `prescriptions` | write | 3 (GHSA-pvvj-mv7h-7847, ...) |
| `pro_assessments` | tick | 1 (GHSA-p989-5pwh-j34p) |
| `procedure_order` | tick+write | 4 (GHSA-3vvq-pfq6-pw98, ...) |
| `questionnaire_response` | tick+write | 2 (GHSA-5xf2-3h9x-f4m6, ...) |
| `rule_patient_data` | tick+write | 1 (GHSA-xqq3-59h5-xhmr) |
| `transactions` | write | 5 (GHSA-32cq-gh7x-jpqw, ...) |

## Parameters

| Parameter | Public advisories |
|---|---|
| `PatientID` | 1 (GHSA-6h9j-m5w9-8938) |
| `amendment_id` | 1 (GHSA-m3h6-qq4x-f2r5) |
| `assessmentOID` | 1 (GHSA-p989-5pwh-j34p) |
| `catid` | 1 (GHSA-hfc4-h46c-6rm5) |
| `cpid` | 2 (GHSA-7wm8-wp6x-fm3v, ...) |
| `db_id` | 1 (GHSA-ppg9-2f9f-chc4) |
| `delete_id` | 2 (GHSA-7wm8-wp6x-fm3v, ...) |
| `deletelid` | 1 (GHSA-2vmh-4qqj-x6wr) |
| `docUpdateId` | 1 (GHSA-8gj5-r8vm-mghq) |
| `doc_id` | 2 (GHSA-3vxh-7hh5-vhhm, ...) |
| `docid` | 3 (GHSA-5293-8q47-cf44, ...) |
| `document_id` | 2 (GHSA-3vxh-7hh5-vhhm, ...) |
| `drug_id` | 1 (GHSA-hp8p-h8g8-xmg3) |
| `editlid` | 1 (GHSA-2vmh-4qqj-x6wr) |
| `entryID` | 1 (GHSA-xqq3-59h5-xhmr) |
| `execute_report_id` | 1 (GHSA-vm36-mwfp-5jpv) |
| `form_entryID` | 1 (GHSA-xqq3-59h5-xhmr) |
| `form_pid` | 2 (GHSA-c9wg-vrr9-65wj, ...) |
| `formid` | 2 (GHSA-h3xx-8cp7-hf7m, ...) |
| `history_sdoh_id` | 1 (GHSA-9245-7wjc-r885) |
| `id` | 14 (GHSA-3mg9-27fw-m9j6, ...) |
| `itemid` | 1 (GHSA-49jh-c85h-3vc5) |
| `labGuid` | 1 (GHSA-jh2v-595q-h9vc) |
| `layout_id` | 2 (GHSA-fq58-jp5g-x44q, ...) |
| `new_category_id` | 2 (GHSA-89j2-7cg2-mm93, ...) |
| `new_patient_id` | 2 (GHSA-89j2-7cg2-mm93, ...) |
| `new_pid` | 1 (GHSA-jwvx-828p-m5hq) |
| `newid` | 2 (GHSA-fq58-jp5g-x44q, ...) |
| `note_id` | 1 (GHSA-5wh3-jvv7-jgjr) |
| `noteid` | 1 (GHSA-88jx-hfpc-548h) |
| `order_id` | 1 (GHSA-3vvq-pfq6-pw98) |
| `orderid` | 1 (GHSA-xmjf-8fc9-hh38) |
| `parentid` | 1 (GHSA-49jh-c85h-3vc5) |
| `patientId` | 2 (GHSA-39jh-r9hg-rwg7, ...) |
| `patient_id` | 3 (GHSA-74j7-7q95-rvxg, ...) |
| `pid` | 12 (GHSA-39jh-r9hg-rwg7, ...) |
| `recid` | 1 (GHSA-hf37-5rp9-j27j) |
| `report_id` | 1 (GHSA-6h9j-m5w9-8938) |
| `sale_id` | 1 (GHSA-hp8p-h8g8-xmg3) |
| `set_encounterid` | 1 (GHSA-v6qj-gwc5-gf2f) |
| `set_pid` | 2 (GHSA-r3q3-p493-95x8, ...) |
| `specimen_id` | 1 (GHSA-3vvq-pfq6-pw98) |
| `template_id` | 1 (GHSA-vc2h-x8xf-8jcv) |
| `thisenc` | 1 (GHSA-52fh-mqq2-wmh9) |
| `thispid` | 1 (GHSA-52fh-mqq2-wmh9) |
| `tracker_id` | 1 (GHSA-2984-qxv9-6r62) |
| `transid` | 2 (GHSA-gfc4-6w8q-mpqw, ...) |
| `update_id` | 2 (GHSA-7wm8-wp6x-fm3v, ...) |
| `uuid` | FLAGGED | non-public provenance - see below |
| `visitid` | 1 (GHSA-h3xx-8cp7-hf7m) |
