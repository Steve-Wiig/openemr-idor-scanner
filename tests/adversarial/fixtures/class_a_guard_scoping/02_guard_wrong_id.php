<?php require_once("../../globals.php");
function save_form() {
    $form_id = $_GET["form_id"];
    $id = $_GET["id"];
    EncounterFormAccess::assertFormBelongsToSessionPatient($form_id);
    sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [$_GET["weight"], $id]);
}