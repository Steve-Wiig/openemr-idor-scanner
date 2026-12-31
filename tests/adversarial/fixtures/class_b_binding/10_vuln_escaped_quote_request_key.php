<?php
require_once("../../globals.php");
// Same shape, request-supplied key: must still flag after the fix.
$id = $_GET["id"];
sqlStatement("UPDATE form_vitals SET note = ? WHERE id = ?", ["a\"b,c", $id]);
