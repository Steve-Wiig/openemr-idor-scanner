<?php require_once("../../globals.php");
function save_form() {
    $id = $_GET["id"];
    EncounterFormAccess::assertFormBelongsToSessionPatient($id);
    sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [$_GET["weight"], $id]);
}