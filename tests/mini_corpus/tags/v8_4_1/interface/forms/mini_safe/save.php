<?php
require_once("../../globals.php");
$id = $_GET['id'];
$pid = $_SESSION['pid'];
sqlStatement("UPDATE form_minia SET note = ? WHERE id = ? AND pid = ?", [$_POST['note'], $id, $pid]);
