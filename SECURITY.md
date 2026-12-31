# Security Policy

## Reporting a vulnerability in OpenEMR

This repository is an analysis tool. If you use it and confirm a vulnerability in
OpenEMR itself, report it to the OpenEMR maintainers through their private GitHub
security advisory process, not to this repository and not in a public issue.

## What this repository publishes

Methodology, aggregate validation figures, and remediation-tracking results.
It does not publish file paths, mechanisms, or reproduction steps for unpatched
findings. Those are withheld until upstream remediation is available.

The one exception is the remediation-cleared set: per-file records for those files
are published in `docs/TEMPORAL_LABELS.md`, because each stopped being flagged after the upstream remediation wave
(remediation timing, not runtime confirmation). That
list is gated against a measured pin by `research/check_published_scope.py`, so a
path outside the cleared set fails CI.

## Reporting an issue with this tool

Open a GitHub issue for false positives, false negatives, or bugs in the scanner.
If the report would disclose an unpatched OpenEMR vulnerability, contact the
maintainer privately instead.