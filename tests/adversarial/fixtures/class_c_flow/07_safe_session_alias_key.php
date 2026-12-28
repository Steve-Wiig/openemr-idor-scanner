<?php
require_once("../../globals.php");
$pid = $_SESSION['pid'];
$form_pid = $pid;
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
sqlStatement("UPDATE form_vitals SET weight = 1 WHERE id = ? AND pid = ?", [$id, $form_pid]);
