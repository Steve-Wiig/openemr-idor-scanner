<?php
require_once("../../globals.php");
// Guard precedes the wrapper; the write inside it is owned.
$formid = $_GET['formid'];
EncounterFormAccess::assertFormBelongsToSessionPatient((int) $formid, "vitals");
QueryUtils::inTransaction(function () use ($formid) {
    QueryUtils::sqlStatementThrowException("DELETE FROM form_vitals WHERE id = ?", [$formid]);
});
