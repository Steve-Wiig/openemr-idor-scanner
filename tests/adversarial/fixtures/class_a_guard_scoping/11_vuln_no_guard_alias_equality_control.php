<?php
require_once("../../globals.php");
// VULN CONTROL: identical shape to the SAFE case but WITHOUT the ownership guard.
// Nothing establishes ownership, so the request-scoped write must stay FLAGGED before
// AND after the fix. If the fix clears this, it is blanket-clearing and unsound.
$pid = $_GET['pid'];
$alias = $pid;
if ($alias == $pid) {
    error_log("alias matches pid");
}
sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ?", [$_GET['weight'], $alias]);
