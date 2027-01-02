<?php
require_once("../../globals.php");
// Genuine session assignment scopes the write. The == comparison on the request id
// must not change that: real assignments still grant session provenance after the fix.
$pid = $_SESSION['pid'];
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
if ($id == $_SESSION['pid']) {
    error_log("id matches session");
}
sqlStatement("UPDATE form_vitals SET weight = 1 WHERE pid = ?", [$pid]);
