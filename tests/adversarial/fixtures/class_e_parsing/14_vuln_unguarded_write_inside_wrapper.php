<?php
require_once("../../globals.php");
// Same wrapper, no ownership guard: must still flag.
$formid = $_GET['formid'];
QueryUtils::inTransaction(function () use ($formid) {
    QueryUtils::sqlStatementThrowException("DELETE FROM form_vitals WHERE id = ?", [$formid]);
});
