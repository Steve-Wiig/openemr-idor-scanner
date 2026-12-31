<?php
require_once("../../globals.php");
// SQL split across concatenated literals; WHERE must still be read.
$id = $_GET["id"];
$weight = $_POST["weight"];
$pid = $_SESSION["pid"];
sqlStatement("UPDATE form_vitals SET weight = ? WHERE " . "pid = ? AND id = ?", [$weight, $pid, $id]);
