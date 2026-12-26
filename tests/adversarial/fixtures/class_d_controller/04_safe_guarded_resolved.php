<?php require_once("../../globals.php");
class BaseController {
    public function saveVitals($id) {
        EncounterFormAccess::assertFormBelongsToSessionPatient($id);
        sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [$_GET["weight"], $id]);
    }
}
class ChildController extends BaseController {
}
$ctrl = new ChildController();
$ctrl->saveVitals($_GET["id"]);