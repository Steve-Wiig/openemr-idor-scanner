<?php require_once("../../globals.php");
$sql = <<<SQL
UPDATE form_vitals SET weight = ? WHERE id = ?
SQL;
sqlStatement($sql, [$_GET["w"], $_GET["id"]]);