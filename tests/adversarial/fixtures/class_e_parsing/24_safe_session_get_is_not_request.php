<?php
require_once("../../globals.php");
$formid = $_GET['formid'];
$pid = $session->get('pid');
sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ?", [1, $pid]);
