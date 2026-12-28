<?php
require_once("../../globals.php");
$binds = [$_GET["id"], $_SESSION["pid"]];
sqlStatement("INSERT INTO form_vitals (created_by, pid) VALUES (?, ?)", $binds);
