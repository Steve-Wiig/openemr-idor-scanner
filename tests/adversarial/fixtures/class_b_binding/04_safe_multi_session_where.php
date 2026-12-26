<?php require_once("../../globals.php");
function save_form() {
    sqlStatement("UPDATE form_vitals SET weight = ? WHERE pid = ? AND encounter = ?", [$_GET["weight"], $_SESSION["pid"], $_SESSION["encounter"]]);
}