<?php require_once("../../globals.php");
$note = "This form does not UPDATE form_vitals directly.";
$pid = $_SESSION["pid"];
sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ?", [$_GET["w"], $pid]);