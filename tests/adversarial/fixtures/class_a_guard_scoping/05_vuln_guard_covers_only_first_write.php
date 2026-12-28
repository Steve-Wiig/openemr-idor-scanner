<?php
require_once("../../globals.php");
$pid1 = $_SESSION["pid"];
$pid2 = $_GET["pid"];
EncounterFormAccess::assertFormBelongsToSessionPatient($pid1);
sqlStatement("UPDATE form_vitals SET weight = 1 WHERE pid = ?", [$pid1]);
sqlStatement("UPDATE form_vitals SET weight = 2 WHERE pid = ?", [$pid2]);
