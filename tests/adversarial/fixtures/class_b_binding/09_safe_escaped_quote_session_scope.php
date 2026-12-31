<?php
require_once("../../globals.php");
// Escaped quote inside a bind string must not break argument splitting.
$pid = $_SESSION["pid"];
$id = $_GET["id"];
sqlStatement("UPDATE form_vitals SET note = ? WHERE pid = ? AND id = ?", ["a\"b,c", $pid, $id]);
