<?php
require_once("../../globals.php");
// $pid is request-derived (alias of $_GET['id']). The == comparison only logs a
// match; it does not guard the write. Parsing == as an assignment wrongly grants
// $pid session provenance and clears a write scoped by request data (false negative).
$id = $_GET['id'];
$pid = $id;
if ($pid == $_SESSION['pid']) {
    error_log("pid matches session");
}
sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ?", [$_GET['weight'], $pid]);
