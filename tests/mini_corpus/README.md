# Synthetic temporal mini-corpus

Tiny synthetic OpenEMR-shaped trees that let CI exercise
`research/validate_temporal.py` end to end. These are NOT OpenEMR measurements.

**Naming smell, documented deliberately:** the harness hardcodes tag names as
semantic roles (`v8_2_0` = base, `v8_3_0` = first remediation wave, `v8_4_1` =
later wave, `v8_5_0` = latest). The synthetic directories reuse those names with
synthetic content. Renaming the harness roles is a separate change.

Layout: six handlers per tag. `mini_strong` clears at v8_3_0, `mini_later` at
v8_4_1, `mini_weak` persists and is named in a post-split advisory, `mini_known`
is named in a pre-split advisory, `mini_triage` persists unnamed, `mini_safe` is
session-scoped throughout. Expected: strong=1, additional=1, weak=1, leads
5/4/3/3.
