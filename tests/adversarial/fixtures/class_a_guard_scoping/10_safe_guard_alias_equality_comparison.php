<?php
require_once("../../globals.php");
// The guard establishes ownership of $pid; $alias is a genuine copy of it and scopes
// the write. The if-comparison only logs; it must not strip the alias of guard coverage.
// Before the fix the == was parsed as an assignment, clobbering last-assignment-wins and
// over-flagging this guarded write (false positive).
$pid = $_GET['pid'];
EncounterFormAccess::assertFormBelongsToSessionPatient($pid);
$alias = $pid;
if ($alias == $pid) {
    error_log("alias matches pid");
}
sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ?", [$_GET['weight'], $alias]);
