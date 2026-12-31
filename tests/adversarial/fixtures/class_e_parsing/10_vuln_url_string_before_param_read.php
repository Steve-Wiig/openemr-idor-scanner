<?php
require_once("../../globals.php");
// A URL inside a string must not blank the parameter read that follows it.
$base = "https://example.org/path"; $id = $_GET['pid'];
sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [1, $id]);
