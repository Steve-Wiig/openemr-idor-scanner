<?php
require_once("../../globals.php");
$pid = $_SESSION['pid'];
$uid = $_SESSION['authUserID'];
$enc = $_GET['encounter'];
sqlInsert(<<<'SQL'
INSERT INTO ar_session
SET payer_id = 0, patient_id = ?, user_id = ?
SQL
, [$pid, $uid]);
