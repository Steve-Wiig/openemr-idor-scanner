# Write-surface coverage

The limitations list says the reach gate requires a `globals.php` bootstrap and that
writes outside it are invisible. This puts a number on that, measured with
`research/measure_coverage.py` at the pinned tag checkouts.

| Checkout | PHP files | pass reach | pass param | write statements | in reach-passing files | outside reach | dynamic-table |
|---|---|---|---|---|---|---|---|
| v8_5_0 | 4350 | 689 | 197 | 2157 | 729 | 1428 (66.2%) | 32 |
| v8_6_0 | 4724 | 661 | 205 | 2269 | 716 | 1553 (68.4%) | 31 |

**The reachable slice shrank while the codebase grew.** Files rose 4350 -> 4724, but
files passing the reach gate fell 689 -> 661 and writes inside them fell 729 -> 716.
Writes outside the gate rose 1428 -> 1553.

## What this does not tell you

- **Not a recall estimate.** The writes outside reach have no ground truth here.
  This measures the surface the detector *could* consider, not what it misses that
  matters.
- **"In reach" is an upper bound, not the analysed count.** The parameter gate
  narrows it further, and only files with an unguarded write become leads.
- **Regex census, not a parser.** Statements are counted with the detector's own
  write pattern, so the denominator shares its blind spots - notably dynamic table
  names, counted separately above and never emitted as leads.

## Why the trend matters

Per-lead attribution at v8_6_0 found the same mechanism behind three of the four
leads that disappeared: SQL construction and request-identifier reads moving out of
bootstrap-including interface files into helper, DTO and service classes, with the
writes themselves unchanged. A lead count that falls because code moved is not
evidence of remediation, and this census makes that drift visible instead of letting
it look like progress.

Reproduce: `python research/measure_coverage.py --revisions-dir <checkouts> --tags
v8_5_0 v8_6_0`.

Every scan now reports these same counters inline in `stats.gates` and
`stats.writes` (see `docs/OUTPUT_SCHEMA.md`). The census and a scan share the
detector's write pattern, so their figures reconcile by construction rather than
by coincidence.
