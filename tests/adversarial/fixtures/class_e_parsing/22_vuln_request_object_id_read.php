<?php
require_once("../../globals.php");
$id = $request->query->getString('id');
sqlStatement("UPDATE form_vitals SET weight = ? WHERE id = ?", [1, $id]);
