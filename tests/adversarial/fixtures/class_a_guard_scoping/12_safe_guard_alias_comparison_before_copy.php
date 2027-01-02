<?php
require_once("../../globals.php");
// ORDER CONTROL: the comparison precedes the genuine copy. Last-assignment-wins lets the
// later real copy ($alias = $pid) restore guard coverage, so this is cleared before AND
// after the fix. Confirms the fix is order-sensitive, not a blanket change.
$pid = $_GET['pid'];
EncounterFormAccess::assertFormBelongsToSessionPatient($pid);
$alias == $pid;
$alias = $pid;
sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ?", [$_GET['weight'], $alias]);
