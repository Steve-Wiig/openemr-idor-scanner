<?php
require_once("../../globals.php");
$binds = [$_SESSION["pid"], $_GET["pid"]];
sqlStatement("INSERT INTO form_vitals (created_by, pid) VALUES (?, ?)", $binds);
