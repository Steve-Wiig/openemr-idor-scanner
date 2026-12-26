<?php require_once("../../globals.php");
function save_form() {
    sqlStatement("UPDATE form_vitals SET weight = ?, note = ? WHERE pid = ?", [$_GET["weight"], $_SESSION["pid"], $_GET["pid"]]);
}