<?php
require_once("../../globals.php");
// Session pid is overwritten by a request-controlled cookie: the write is NOT owned.
$pid = $_SESSION['pid'];
$pid = $_COOKIE['pid'];
sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ?", [$_GET['id'], $pid]);
