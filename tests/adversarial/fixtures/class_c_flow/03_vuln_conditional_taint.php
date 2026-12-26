<?php require_once("../../globals.php");
function save_form() {
    $pid = $_SESSION['pid'];
    if ($confirmed) {
        $pid = $_GET['pid'];
    }
    sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ?", [$_GET["weight"], $pid]);
}
