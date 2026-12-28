<?php
require_once("../../globals.php");
$pid = $_SESSION['pid'];
$formIdInput = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
$formId = is_int($formIdInput) && $formIdInput >= 0 ? $formIdInput : 0;
sqlStatement("UPDATE form_vitals SET weight = 1 WHERE id = ? AND pid = ?", [$formId, $pid]);
