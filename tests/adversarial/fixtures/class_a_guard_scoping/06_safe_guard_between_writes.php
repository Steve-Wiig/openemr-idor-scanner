<?php
require_once("../../globals.php");
$pid = $_SESSION["pid"];
$id = $_GET["id"];
sqlStatement("UPDATE form_vitals SET weight = 1 WHERE pid = ?", [$pid]);
EncounterFormAccess::assertFormBelongsToSessionPatient($id);
sqlStatement("UPDATE form_vitals SET weight = 2 WHERE id = ?", [$id]);
