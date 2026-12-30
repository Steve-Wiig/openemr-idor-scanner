<?php
require_once("../../globals.php");
// A ')' inside the SQL string must not terminate the call's argument list.
$pid = $_SESSION['pid'];
$w = $_GET['id'];
sqlStatement("UPDATE form_vitals SET note = ')' , weight = ? WHERE pid = ?", [$w, $pid]);
