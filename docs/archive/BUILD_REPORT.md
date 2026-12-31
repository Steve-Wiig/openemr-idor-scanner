> **Archived build log - not reproducible from the public tree.**
> This is an internal snapshot of the ML-feasibility experiment. It references inputs
> that are gitignored or absent (`labels.jsonl`, `output/*.json`, local seed lists), so
> its counts cannot be recomputed from a fresh clone. It is kept rather than deleted
> because the experiment's headline result was later withdrawn, and that record is
> worth retaining. For the current adjudication position see `docs/ADJUDICATION.md`;
> for inputs that *are* reproducible see `docs/REPRODUCIBILITY.md`.
>
> Its fixture counts are historical and are NOT gated: the live count assertions in
> `research/lead_fingerprint.py` read README and ROADMAP only.
>
> Nothing here is a current claim about detection or precision.

# BUILD REPORT - ML Foundation

## 1. What was built
- .gitignore: added data/ exclusion
- src/idor_features.py: feature-extraction module (regex + AST stub)
- src/separability.py: separability statistics module (no model fitting)
- src/build_corpus.py: labeled corpus generator emitting data/corpus.jsonl
- BUILD_REPORT.md: this report

## 2. Feature catalog
14 features (under the 15-feature cap). See src/idor_features.py.
- General (8): f_verb_update, f_verb_delete, f_verb_insert, f_verb_replace, f_bind_count, f_has_guard_call, f_has_acl_check, f_is_admin_path
- WHERE-pid-scoping (1): f_where_has_pid
- own-record (1): f_insert_no_where
- AST stubs, always 0 (3): f_ast_guard_dominates, f_ast_guard_relevant, f_ast_guard_distance

## 3. Corpus statistics
- Total labels: 23
- TP count: 17
- FP count: 6
- Per-FP-class counts: admin-gated 2, own-record 1, module-acl 1, design-negative 1, unclassified 1 (adversarial SAFE fixture that still produced an unguarded write)
- Versions covered: v8_5_0 only
- Labels from labels.jsonl (adjudication): 12
- Labels from adversarial fixtures: 11 (VULN -> TP; SAFE fixtures skipped unless they produce an unguarded write)
- Labels from seed list: 0 (all 11 seed paths already present in labels.jsonl)
- Labels from known_vulns.json: 0 (no matches beyond label_bank / adversarial)
- Note: the 12 labels.jsonl-sourced records were surfaced via output/*.json scan artifacts. output/*.json provides the lead file+line; labels.jsonl provides the label. There is no distinct "output" label_source.

## 4. Separability findings
| feature | TP mean | FP mean | direction | score | baseline | verdict |
|---|---|---|---|---|---|---|
| f_bind_count | 8.94 | 1.00 | high=TP | 20 | 17 | SEPARATES (recall 0.88) (historical figure from 2026-12-26 build; the pooled 18-TP denominator was later withdrawn - see README validation) |
| f_has_acl_check | 0.12 | 0.83 | low=TP | 20 | 17 | SEPARATES (recall 0.88) (historical figure from 2026-12-26 build; the pooled 18-TP denominator was later withdrawn - see README validation) |
| f_insert_no_where | 0.06 | 0.00 | low=TP | 16 | 17 | does not separate |
| f_verb_insert | 0.06 | 0.00 | low=TP | 16 | 17 | does not separate |
| f_verb_update | 0.88 | 1.00 | high=TP | 15 | 17 | does not separate |
| f_has_guard_call | 0.24 | 0.17 | low=TP | 14 | 17 | does not separate |
| f_where_has_pid | 0.41 | 0.17 | high=TP | 12 | 17 | does not separate |
| f_ast_guard_dominates | 0.00 | 0.00 | none | 0 | 17 | stub (all zeros) |
| f_ast_guard_relevant | 0.00 | 0.00 | none | 0 | 17 | stub (all zeros) |
| f_ast_guard_distance | 0.00 | 0.00 | none | 0 | 17 | stub (all zeros) |
| f_is_admin_path | 0.00 | 0.00 | none | 0 | 17 | dead (no admin paths matched) |
| f_verb_delete | 0.00 | 0.00 | none | 0 | 17 | dead (no DELETE writes) |
| f_verb_replace | 0.00 | 0.00 | none | 0 | 17 | dead (no REPLACE writes) |

- Single best feature: tie - f_bind_count and f_has_acl_check, both score 20 vs baseline 17.
- Score vs baseline: 20 vs 17 (margin 3).
- Recall@18-TP: NOT CHECKED (historical recall-gate denominator; the pooled 18-TP figure was later withdrawn - see README validation) (see section 5). Best-feature corpus recall is 0.8824 (15 of 17 TPs), which FAILS the 1.0 recall gate.

Interpretation:
- Two features beat baseline, but both fail the recall gate (0.8824 < 1.0 (historical figure from 2026-12-26 build; the pooled 18-TP denominator was later withdrawn - see README validation)). A threshold filter on either would drop 2 real TPs. Only a score-only ranker (annotate, never drop) is defensible.
- f_has_acl_check is partially circular: the admin-gated and module-acl FP classes are defined by having ACL checks, so this feature partly reconstructs the label.
- The dominant real-world FP class (WHERE-pid-scoping) has ZERO labeled examples here, so this separability does not reflect the FP distribution the scanner actually faces.
- f_bind_count is skewed by one outlier TP (max 87 binds); the effective signal is roughly "has >= 2 binds."

## 5. Validation
- tests/adversarial/run.py: 62/62 PASS
- tests/test_smoke.py: PASS
- Temporal-split labels intact in corpus: NOT CHECKED. The temporal harness emits several lists (cleared-at-v8_3_0, cleared-at-v8_4_1, persisting-named, triage) with different evidentiary standards; none are wired into this corpus build. See README validation section. Corpus draws from labels.jsonl (12 labels: 7 TP + 5 FP), flagged adversarial fixtures (VULN -> TP), seed list (0 added), and output/*.json scan artifacts. Recall gate against the 18 temporal TPs (historical recall-gate denominator; the pooled 18-TP figure was later withdrawn - see README validation) must be verified separately after they are added as a label source.

## 6. Decisions & assumptions
- Lead line extracted from lead["unguarded"][0][1] (regex method) or lead["chain"][0]["line"] (controller method).
- labels.jsonl labels are per-file (no line field). All leads from a labeled file inherit that file's label; dedup by (file, line).
- Label-source precedence: labels.jsonl > adversarial fixture > seed list > known_vulns.json.
- source_text resolved via resolve_source_text(): scanner repo first, then <OPENEMR_REVISIONS>/<version>/.
- Adversarial fixtures: VULN -> TP, SAFE -> FP; SAFE fixtures with no unguarded write skipped.
- Seed paths that cannot be resolved are skipped with a warning.
- AST features are explicit stubs returning 0; real tree-sitter logic deferred.
- f_where_mixes_keys was dropped: WHERE clause contains only ? placeholders; request/session provenance lives in bind arrays, not SQL text.
- build_corpus.py patched to handle both dict-with-leads and bare-list output/*.json formats, and to skip non-dict lead items.

## 7. Blockers / what was NOT built
- No trained model (out of scope).
- AST features are stubs (zeros); ast_phase4b.py tree-sitter logic not refactored in.
- 18 PENDING corpus rows in labels.jsonl skipped; only 12 confident labels used. These are ML-corpus rows, not scanner leads; the README's triage queue counts scanner leads, a different population.
- Temporal-split labels (13 cleared at v8_3_0, 2 more at v8_4_1, 9 persisting-named, 20 triage) not yet wired into this corpus.
- Corpus (23 samples) is below the realistic threshold for modeling; dominant FP class unrepresented.

## 8. Recommended next steps
- CORPUS INSUFFICIENT FOR MODELING. Do not fit a model.
- Hand-weighted scorer NOT justified yet: best features fail the recall gate (0.8824 < 1.0 (historical figure from 2026-12-26 build; the pooled 18-TP denominator was later withdrawn - see README validation)).
- Next: adjudicate the 18 PENDING rows in labels.jsonl to grow the corpus toward ~35-40 and populate the WHERE-pid-scoping FP class, then re-run separability.
- Feature-gap weakness: own-record inserts and module-ACL-policy each have one feature; WHERE-pid-scoping has no labeled examples.
