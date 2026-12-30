<?php
require_once("../../globals.php");
// Cookie-driven endpoint: no superglobal GET/POST, must still be analyzed.
$pid = $_COOKIE['pid'];
sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ?", [1, $pid]);
