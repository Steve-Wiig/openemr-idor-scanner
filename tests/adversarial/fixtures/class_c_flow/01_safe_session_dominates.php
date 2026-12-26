<?php require_once("../../globals.php");
function save_form() {
    $pid = $_SESSION['pid'];
    sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ?", [$_GET["weight"], $pid]);
}
