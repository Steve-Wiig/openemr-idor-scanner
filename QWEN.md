# QWEN.md — openemr-idor-scanner working contract

## Definition of done
DONE = you RAN these and pasted the output. Never report success from reading code:
  python tests/run_all.py                          (expect 7/7)
  python research/lead_fingerprint.py --check
  python research/check_published_scope.py
  python research/check_signature_provenance.py

## Detector changes
- Detection path (src/) stays deterministic. No LLM/network calls in it.
- Every fix ships paired fixtures (SAFE + VULN) in tests/adversarial/fixtures/,
  labeled in labels.json. Prove red BEFORE, green AFTER, on the SPECIFIC fixture
  line — not the suite exit code.
- Fixtures must pass BOTH gates: globals.php include (reach) AND a request read
  of an identifier key ($_GET['pid']/'id'/'formid', filter_input). $_POST['note'] is inert.
- Adding fixtures: bump README/ROADMAP counts BEFORE run_all (count gate).
- Contract changes: state in CHANGELOG + commit; re-express green tests that
  encoded the old contract. Never silently flip.

## Instrument rules (each cost an abort here)
- Anchors/check strings from PRINTED current text, never memory.
- py_compile generated scripts before running.
- All file writes newline="\n" (Windows, core.autocrlf=input).
- Checked git helpers (check returncode); git add -A -- <paths> after git mv.
- git status --porcelain: slice [3:] from RAW output, never .strip() it whole.
- Unexpected untracked file: report, LEAVE ALONE. Never stage, never delete.
- verdict(): owned=True = FLAGGED, False = cleared, None = gates not reached.
- scan() doesn't set schema_version (main does). Set it in probes.
- analyze() unguarded_writes are TUPLES; lead_schema.write_objects() normalises.

## Disclosure
- Candidate lead PATHS never in shipped docs. output/*.local.json never staged.
- Cited advisory: verify MECHANISM against its text, not just ID existence.

## Owner-gated — propose, never decide
- Provenance remove/restore; src/ reach gate; AST adoption (due 2027-01-31);
  blinded adjudication; upstream comments (standing decision: NO).
- No pushes to master. Measurement pins change only via the remeasure flow,
  only when the owner asks.