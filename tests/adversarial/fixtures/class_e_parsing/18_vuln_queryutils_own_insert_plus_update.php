<?php
require_once("../../globals.php");
$formid = $_GET['formid'];
$pid = $_SESSION['pid'];
$note = $_POST['note'];
$query = "INSERT INTO form_clinic_note (history, plan) VALUES (?, ?)";
$newid = QueryUtils::sqlInsert($query, [$note, $note]);
addForm($encounter, "Clinic Note", $newid, "clinic_note", $pid, $userauthorized);
$rid = $_POST['id'];
sqlStatement("UPDATE form_clinic_note SET plan = ? WHERE id = ?", [$note, $rid]);
