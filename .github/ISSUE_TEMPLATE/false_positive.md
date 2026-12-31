---
name: False positive
about: A lead that is actually safe (session-bound, own-record, ACL-gated by design, etc.)
labels: ["false-positive"]
---

**Scanner commit** (`git rev-parse --short HEAD`):

**File and line** (repo-relative path):

**Minimal PHP snippet** that reproduces the verdict (include the globals.php require
and the identifier read):

```php
```

**Expected vs actual verdict** — paste `reach`, `param`, `owned` from
`python -c "import sys; sys.path.insert(0,'src'); import scan; print(scan.verdict(open('file.php').read()))"`:

**Why it is safe** (session-derived pid, server-generated id, ownership guard,
cross-patient by design, caller-side ACL, ...):

**Suggested fixture** (SAFE label) if you have one:
