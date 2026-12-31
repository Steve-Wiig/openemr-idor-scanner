<?php
require_once("../../globals.php");
// Guard covers a DIFFERENT key than the write uses: must still flag.
$formid = $_GET['formid'];
$other = $_GET['id'];
EncounterFormAccess::assertFormBelongsToSessionPatient((int) $other, "vitals");
QueryUtils::inTransaction(function () use ($formid) {
    QueryUtils::sqlStatementThrowException("DELETE FROM form_vitals WHERE id = ?", [$formid]);
});
