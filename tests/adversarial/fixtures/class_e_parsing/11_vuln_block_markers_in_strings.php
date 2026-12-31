<?php
require_once("../../globals.php");
// Comment markers inside strings must not blank the span covering the read.
$a = "/* not a comment"; $id = $_GET['pid']; $b = "*/";
sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [1, $id]);
