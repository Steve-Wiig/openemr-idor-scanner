# Lead output schema

Current: **2.0** (`schema_version`). Schema 1.0 emitted positional write tuples;
2.0 emits named objects and stable IDs. The change was made deliberately before
the format ossified, while there are no external consumers to migrate.

## Top level

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | `"2.0"` |
| `leads` | array | lead objects, novel first then known, each sorted by file |
| `novel` / `known` | arrays | the same lead objects partitioned by advisory-corpus membership |
| `stats` | object | `files_considered`, `files_scanned`, `read_errors`, `gates`, `writes` |
| `baseline` | object | present only with `--baseline`: `new_count`, `new_files` |

`stats.read_errors` lists files that could not be read. Those files were **not**
scanned and must not be read as cleared.

## Lead object

| Field | Type | Meaning |
|---|---|---|
| `file` | string | repo-relative path |
| `known` | bool | path appears in the advisory corpus |
| `method` | string | `regex` (SQL lane) or `controller` (class-method lane) |
| `lead_id` | string | 16-hex ID over file, method and the sorted write IDs (or chain) |
| `unguarded` | array | named write objects (regex lane) |
| `chain` | array | resolution chain (controller lane) |
| `include_guard_unresolved` | bool | optional; an ownership guard was found in an included file but could not be tied to this write |

## Write object

| Field | Type | Meaning |
|---|---|---|
| `id` | string | 16-hex statement ID (below) |
| `table` | string | write target |
| `line` | int | **display-only**; not part of any identity |
| `verb` | string | UPDATE / DELETE / INSERT / REPLACE |
| `bind_source` | string | `inline-call`, `var:<name>`, or `none` |
| `bind_vars` | array | variable names in the bind expression |
| `where` | string | WHERE fragment (truncated at 80 chars; may be empty for concatenated SQL) |
| `where_truncated` | bool | the WHERE fragment is known incomplete; an empty `where` is then not evidence of an unscoped write |

Leads carry **every** unguarded write and every resolved chain entry. An earlier
version kept only the first six writes and three chain entries; that was a display
limit applied to machine-readable data, and it hid new sinks from `--baseline` and
from SARIF. Console previews remain capped.

**Identity migration:** `lead_id` hashes the sorted write IDs, so a file that was
over the old cap gets a new `lead_id`, and a baseline captured before this change
reports its previously hidden writes as new **once**. Statement IDs themselves are
unchanged; re-capture the baseline after upgrading.
gate evaluates every write. A full per-file write inventory is a separate concern
from the lead list.

### Statement ID

`sha256(file | table | VERB | norm(where) | ordinal)[:16]`, where `norm` removes all
whitespace and lowercases. The 0-based ordinal disambiguates repeated identical
statements within a file and is stable under line-number drift as long as statement
order is unchanged. Two statements differing only beyond the 80-char WHERE
truncation share a base key and are separated by the ordinal.

IDs exist for baseline diffing and for write-level labelled datasets: a label
attaches to a statement identity, not to a line number.

## Migration from 1.0

`[table, line, bind_source, bind_vars, where]` -> the named fields above; `verb` and
`id` are new. All in-repo consumers were updated in the same commit. The lead
fingerprint hashes file names only, so it cannot detect a change in write
serialization or in the number of writes reported per lead; a per-write A/B across
five pinned tags is what verifies this change is serialization-only.

## SARIF output (`--sarif`)

SARIF 2.1.0, one result per unguarded write plus one per controller-lane lead.
`level` is `warning` for every result: candidates requiring adjudication, not
confirmed findings. `partialFingerprints["statementId/v1"]` carries the statement
ID (controller leads use `leadId/v1`), so a code-scanning UI tracks a result across
line-number drift. `properties` carries `known`, `table`, `verb`, `bindSource` and
`where`. Artifact URIs are repo-relative.

## Baseline comparison (`--baseline`)

A lead is new when it contributes a statement ID absent from the baseline.
Controller-lane leads carry no statement IDs and compare on `(file, method)`. Line
numbers take no part. A schema-1.0 baseline is rejected (exit 2) rather than
silently mis-compared. With both gates given, `--baseline` decides the exit code.

### WHERE truncation

`where_truncated` is true when the fragment is known incomplete: the SQL variable
is assembled with `.=` appends (extraction stops at the first statement
terminator), a `.=` precedes the write on its own line, or extraction hit the
400-character cap. It exists because "no WHERE" was previously reported for
concatenated SQL whose real `WHERE id = ?` is unscoped - the lead was correct but
the stated reason was not.

Measured at v8_5_0: 16 of 70 reported writes have an empty WHERE fragment. 6 are
flagged; the other 10 are INSERT/REPLACE, which have no WHERE by design. No
UPDATE/DELETE write reports an unexplained empty fragment.

An earlier revision documented 8 UPDATE/DELETE writes whose WHERE existed in
source but was not extracted. All 8 were caused by PHP concatenation splitting
one statement across literals; merging adjacent literals resolved every one,
with no classification change. The residual list is therefore empty rather than
merely re-counted.

The 80-character display cut is **not** flagged: it shortens a fragment that was
extracted correctly and does not make the reason unreliable. The flag takes no
part in `statement_id`, so baselines are unaffected by it.

### Identity and improved extraction

`statement_id` hashes the normalised WHERE fragment, so **improving WHERE extraction
changes the ID of the affected writes**. This is deliberate: the WHERE is part of
what makes a statement the statement it is, and dropping it would collapse distinct
writes onto the occurrence ordinal alone.

Consequence for baselines: after a detector fix that recovers a previously empty
fragment, `--baseline` against a pre-fix file reports those writes as new even though
their classification did not change. Re-capture the baseline after such a fix, and
read the release notes for the affected count. The split-literal WHERE fix changed
8 statement IDs at v8_5_0 with zero classification flips.

### Index read failures

`stats.read_errors` also includes controller-index read failures, merged and
deduplicated by file. A class file that cannot be read during indexing cannot be
resolved, so detection still fails open for that class - but the result is no longer
readable as clean: `--fail-on-read-errors` exits 3 on an incomplete index as well.

### Coverage counters

`stats.gates` and `stats.writes` say how much of the codebase a scan actually
examined. They are reporting only: no detection decision reads them.

| Field | Meaning |
|---|---|
| `gates.files_reach_pass` | readable files whose bootstrap include the reach gate accepts |
| `gates.files_param_pass` | of those, files that also read a request identifier (or hand off a request bag) |
| `writes.seen` | write statements matched in all readable files |
| `writes.in_reach_files` | of those, in files passing the reach gate |
| `writes.outside_reach` | `seen - in_reach_files`: never analysed |
| `writes.in_analyzed_files` | writes in files that reached ownership analysis |
| `writes.dynamic_table` | writes whose table is a variable; never emitted as leads |
| `writes.guarded` / `writes.unguarded` | ownership-lane verdicts on analysed writes |
| `writes.where_truncated` | analysed writes whose WHERE fragment is known incomplete |

Read these with three limits. `in_analyzed_files` is an **upper bound** on
considered writes, not a recall figure. `unguarded` is counted **before**
include-guard clearance and before the six-writes-per-lead display cap, so it does
not equal the number of write objects in `leads`. And the counts come from the
detector's own write pattern, so they share its blind spots.

### Include-side guards

`resolve_include_guard` reports whether a directly included file contains a
top-level ownership-guard call. That is **file-level evidence, not proof about a
particular write**: the guard may validate a different identifier, appear after the
write, or protect only one of several writes in the handler.

Such a guard therefore no longer clears a lead. The lead is emitted with
`include_guard_unresolved: true`, so a reviewer sees the guard without the scanner
asserting it protects the sink. In-file guards are unaffected and still clear writes
through the ownership lane.

This is a deliberate precision trade: a handler whose included guard genuinely does
protect the write is now reported as a candidate. On the six pinned tags the
include-side path fires zero times, so no published count moves.
