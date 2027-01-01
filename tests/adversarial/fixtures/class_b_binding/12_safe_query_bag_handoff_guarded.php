<?php
require_once("../../globals.php");
use OpenEMR\Common\Http\CurrentRequest;

// Same handoff, but ownership is established before the write.
$req = ExampleRequest::parse(CurrentRequest::get()->query);
$id = $req->recordId;
EncounterFormAccess::assertFormBelongsToSessionPatient($id);
sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [1, $id]);
