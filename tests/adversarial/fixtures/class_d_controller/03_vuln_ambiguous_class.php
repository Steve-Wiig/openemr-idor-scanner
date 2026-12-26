<?php require_once("../../globals.php");
class AmbiguousController {
    public function saveVitals($id) {
        sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [$_GET["weight"], $id]);
    }
}
function getController() { return new AmbiguousController(); }
$ctrl = getController();
$ctrl->saveVitals($_GET["id"]);