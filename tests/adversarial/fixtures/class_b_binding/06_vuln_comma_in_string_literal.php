<?php
require_once("../../globals.php");
$own = $_SESSION["pid"];
$req = $_GET["pid"];
sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ? AND pid = ?", ["a,b", $own, $req]);
