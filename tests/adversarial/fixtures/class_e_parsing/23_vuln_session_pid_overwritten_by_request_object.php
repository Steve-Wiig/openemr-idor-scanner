<?php
require_once("../../globals.php");
$formid = $_GET['formid'];
$pid = $_SESSION['pid'];
$pid = $request->query->getString('pid');
sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ?", [1, $pid]);
