<?php
require_once("../../globals.php");
// Same parsing edge, but the scoping bind is request-controlled: must still flag.
$pid = $_GET['pid'];
$w = $_GET['id'];
sqlStatement("UPDATE form_vitals SET note = ')' , weight = ? WHERE pid = ?", [$w, $pid]);
