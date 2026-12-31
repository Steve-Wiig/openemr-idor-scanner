<?php
require_once("../../globals.php");
$id = $_GET['id'];
sqlStatement("UPDATE form_minia SET note = ? WHERE id = ?", [$_POST['note'], $id]);
