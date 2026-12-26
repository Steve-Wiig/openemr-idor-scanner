<?php require_once("../../globals.php");
class GuardedController {
    public function saveVitals($id) {
        EncounterFormAccess::assertFormBelongsToSessionPatient($id);
        sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [$_GET["weight"], $id]);
    }
}
class UnguardedController {
    public function saveVitals($id) {
        sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [$_GET["weight"], $id]);
    }
}
$ctrl = new UnguardedController();
$ctrl->saveVitals($_GET["id"]);