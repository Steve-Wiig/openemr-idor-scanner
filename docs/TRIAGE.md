# Triaging a lead queue

A lead is a candidate, not a verdict. Work each one to a disposition and record the
reason; the reason is what makes the queue reusable.

## Order of work

1. **Known vs novel.** `known: true` means the path appears in the advisory corpus.
   Start with `known: false`, but do not assume `known: true` is remediated - a path
   can be named in an advisory and still carry a different unguarded write.
2. **Read the write, not the file.** A file can hold a safe INSERT and an unguarded
   UPDATE. Judge the statement the lead points at.
3. **Check the caller.** A write with no ownership check in its own body may be
   reachable only through a caller that gates on ACL. Function-body-unguarded is
   not the same as exploitable.
4. **Check the identifier's origin.** Session-derived, server-generated, row-derived
   and request-derived identifiers have different consequences.

## Dispositions

| Disposition | Meaning |
|---|---|
| `confirmed_exploitable` | Reproduced: an identifier addressed another patient's record |
| `code_flaw_unreachable` | Missing check, but no HTTP path reaches it |
| `acl_gated` | An ACL check gates the path; not an ownership check, but not reachable by the assumed actor |
| `cross_patient_by_design` | The feature intentionally accepts any patient; the write ACL is the correct control |
| `session_bound_false_positive` | The scoping bind is session-derived; the gate did not recognise it |
| `server_generated_id_false_positive` | The key is a record this request just created |
| `duplicate_known` | Already covered by a published advisory or an existing report |
| `inconclusive` | Could not establish either way - record what is missing |

`inconclusive` is not `safe`. Keep it in the queue with the blocking question written
down; do not silently drop it.

## Recording

For each lead keep: path, statement line, disposition, the evidence that decided it
(source excerpt or reproduction), and the reviewer. Aggregate counts by disposition
are publishable even when paths are withheld pending remediation.

Do not compute a precision percentage from a queue that was selected by the detector
itself. A remediation-cleared set selects for true positives by construction; say so
wherever the number appears.
