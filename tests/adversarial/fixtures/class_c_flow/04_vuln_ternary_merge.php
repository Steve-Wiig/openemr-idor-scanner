<?php require_once("../../globals.php");
function save_form() {
    $pid = $confirmed ? $_SESSION['pid'] : $_GET['pid'];
    sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ?", [$_GET["weight"], $pid]);
}
