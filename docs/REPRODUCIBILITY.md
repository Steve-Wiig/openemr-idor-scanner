# Reproducing the temporal-split validation

The headline validation was previously not reproducible: it required four inputs,
none committed. The advisory corpus and tag checkouts are public, and the derived
pair is mechanical.

## The four inputs

| Input | Source | Status |
|---|---|---|
| Advisory corpus | GitHub repository security-advisories API | public; `src/fetch_advisories.py` |
| Tag checkouts | OpenEMR git history at the pinned commits | public; commits listed in the README |
| Schema table list | `CREATE TABLE` / `ALTER TABLE ... ADD` in the checkout's `.sql` files | derived; `research/build_inputs.py` |
| Ownership columns | the subset of the harness's `OWNKEY` columns each table declares | derived; same builder |

Neither derived input is curated. `build_inputs.py` imports `OWNKEY` from
`validate_temporal.py`, so the column vocabulary cannot drift between the builder
and the harness.

## Measured equivalence

The author's original inputs came from a live install (`SHOW TABLES`), so they are
a subset of what a full source parse yields: 314 tables versus 361 from the pinned
commit. That difference does not change the result, because the schema is only
used to *filter tables mined from advisory text*.

Both input sets were run through the harness on the same corpus and the same four
tag checkouts. Three comparisons were required to agree, not just the totals:

1. analysis stdout (excluding the output-path echo line) - identical
2. `--summary-json` counts - identical
3. `--summary-json --include-paths` per-file label lists - identical

Rebuilt-input hashes (LF, no BOM):

```
tables.txt     361 lines  sha256 99b575d72365679b97101383c2caa1624c882a1197171bc9a01b7c6dacfbebd8
ownership.tsv  190 lines  sha256 bd43085a847cd43a068cb6cb9963c6fa037a46fc98bd53cab1e438cf5e2df7b1
```

The signatures derived from the pre-split corpus are 13 tables / 8 parameters
under both input sets. Re-verified after the
request-object identifier extension: identical counts.

## What the harness prints

`--summary-json` writes counts only, by default:

```json
{"scanner_commit": "...", "split": "2026-07-01",
 "advisories": {"pre": 83, "post": 250, "dateless": 12},
 "signature_tables": 13, "signature_params": 8,
 "leads": {"v8_2_0": 35, "v8_3_0": 19, "v8_4_1": 18, "v8_5_0": 18},
 "counts": {"strong": 14, "additional_v8_4_1": 2, "weak": 8, "triage": 20, "union": 32}}
```

Every count published in the README is printed by this command. Earlier versions
took one of them from a separate script; that is no longer the case.

These lead counts use **pre-split signatures** (13 tables / 8 params). They are a
different population from the README's shipped-configuration matrix (60 tables /
50 params) and the two must not be compared directly.

## What is still not published

Per-file records for the persisting candidates and the triage queue. The 14
remediation-cleared labels are published in `docs/TEMPORAL_LABELS.md`. The triage
list contains paths for findings that
are reported but not yet remediated upstream, so `--include-paths` is a local
option and its output is not committed. Aggregate counts are published; the
disposition taxonomy is in `docs/TRIAGE.md`.

A blinded adjudication of the full lead set has not been performed. The author
cannot serve as an independent adjudicator for files whose disposition they
already determined, so no precision percentage is claimed.

## Checking your run

Compare your `summary.json` against the counts above. If `signature_tables` or
`signature_params` differ, the advisory corpus differs - most often because an
unauthenticated fetch returned a partial corpus. The fetcher fails closed on that
(exit 3) unless `--allow-partial` is passed.

## Corpus scope

`src/fetch_advisories.py` reads `repos/openemr/openemr/security-advisories` - the
repository's own advisory listing. Verified current: a fresh authenticated fetch
returned the same 333 published IDs (zero new, zero withdrawn), and re-scanning all
six pinned tags against it produced identical lead sets and identical known/novel
splits. The corpus needed no refresh.

Two properties of that population matter when reading the published counts:

- **Dateless items are local.** The pinned corpus keeps 12 items with no
  `published_at`. They are never mined for signatures (the disclosure guard drops
  them) but they do participate in known-path labelling, so replacing the corpus
  wholesale with a fresh fetch would drop them and flip known leads to novel.
- **Unreviewed global-database advisories are a different population.** A published
  advisory can exist in GitHub's global database with no package metadata and be
  absent from the repository listing; `GHSA-wq2w-mvp4-xrqr` is one. "Novel" therefore
  means "not named in this corpus", not "no advisory exists".

**Measured, not assumed.** A census of unreviewed global-database advisories published
in November 2026 (5090 entries scanned) found 124 mentioning OpenEMR. Every one carries a
CVE already present in this corpus, and in all 124 cases the repository's own advisory
was published *earlier* than the unreviewed entry. They are later unreviewed mirrors of
findings already covered, not additional findings.

Completeness is argued rather than asserted: an ascending crawl covered 11-01..11-23
continuously and found hits on only two days; those two days and the 11-24..11-30 tail
were then each crawled to exhaustion (44 + 80 + 0 hits). The census covers one month,
not all time.

Admitting them would change no published number: zero novel-to-known flips and zero
change to the mined vocabulary. GHSA IDs and CVEs are not interchangeable keys here -
`CVE-2026-148854` is in this corpus while the unreviewed entry carrying it
(`GHSA-gmhh-2gv4-96g5`) is not.

Recommendation: keep the repository-scoped source. Unreviewed text is unvetted, and
mining it into the shipped vocabulary would risk false signatures for no measured gain.
The corpus is unchanged; formally closing the scope question remains the owner's call.
