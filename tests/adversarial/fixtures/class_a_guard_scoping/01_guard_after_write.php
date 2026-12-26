<?php require_once("../../globals.php");
function save_form() {
    $id = $_GET["id"];
    sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [$_GET["weight"], $id]);
    EncounterFormAccess::assertFormBelongsToSessionPatient($id);
}