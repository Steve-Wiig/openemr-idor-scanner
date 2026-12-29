# Output Schema (v1.0)

scan.py writes a JSON object with these top-level keys:

- schema_version (string): currently "1.0". Increment on breaking changes.
- leads (array): all findings, sorted known-first then by file path.
- novel (array): subset of leads where known == false.
- known (array): subset of leads where known == true (path matched the advisory corpus).
- stats (object): files_considered (int), files_scanned (int), read_errors (array of {file, error}). A file that could not be read is counted in read_errors and is NOT treated as cleared.

Each lead object:

- file (string): repo-relative path, forward slashes.
- known (bool): true if the path appears in the advisory suppression set.
- method (string): "regex" (provenance gate) or "controller" (call-chain detector).
- unguarded (array, regex method): write tuples [table, line, source, binds, where].
- chain (array, controller method): controller call links.

Consumers should check schema_version before parsing. Additive fields may appear
within a major version; removing or retyping a field requires a version bump.