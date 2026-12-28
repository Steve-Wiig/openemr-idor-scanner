<?php
require_once("../../globals.php");
$id = $_GET["id"];
$encounter = $_SESSION["encounter"];
EncounterFormAccess::assertFormBelongsToSessionPatient($encounter);
sqlStatement("UPDATE form_vitals SET encounter = ?, weight = 1 WHERE id = ?", [$encounter, $id]);
