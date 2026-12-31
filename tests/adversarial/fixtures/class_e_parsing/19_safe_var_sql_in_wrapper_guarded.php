<?php
require_once("../../globals.php");
// SQL held in a variable; the write sits inside a transaction wrapper.
$formid = $_GET['formid'];
EncounterFormAccess::assertFormBelongsToSessionPatient((int) $formid, "vitals");
QueryUtils::inTransaction(function () use ($formid) {
    $q = "DELETE FROM form_vitals WHERE id = ?";
    sqlStatement($q, [$formid]);
});
