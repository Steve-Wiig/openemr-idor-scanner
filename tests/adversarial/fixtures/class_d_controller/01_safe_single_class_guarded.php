<?php require_once("../../globals.php");
class FormVitalsController {
    public function saveVitals($id) {
        EncounterFormAccess::assertFormBelongsToSessionPatient($id);
        sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [$_GET["weight"], $id]);
    }
}
$ctrl = new FormVitalsController();
$ctrl->saveVitals($_GET["id"]);