<?php
require_once("../../globals.php");
use OpenEMR\Common\Http\CurrentRequest;

// A bag ACCESSOR with a non-identifier key must still not open the gate.
$weight = CurrentRequest::get()->query->getInt('weight');
sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [$weight, $id]);
