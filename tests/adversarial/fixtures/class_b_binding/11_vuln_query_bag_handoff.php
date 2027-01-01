<?php
require_once("../../globals.php");
use OpenEMR\Common\Http\CurrentRequest;

// The whole query bag is handed to a parser: no identifier key is read here.
$req = ExampleRequest::parse(CurrentRequest::get()->query);
$id = $req->recordId;
sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [1, $id]);
