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
| `stats` | object | `files_considered`, `files_scanned`, `read_errors` |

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

A lead reports at most 6 unguarded writes per file (a detector-side cap carried
over unchanged from schema 1.0). It is a reporting cap, not a detection cap: the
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
