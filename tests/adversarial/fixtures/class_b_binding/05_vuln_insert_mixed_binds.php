<?php
require_once("../../globals.php");
$pid = $_GET["pid"];
$sess = $_SESSION["pid"];
sqlStatement("INSERT INTO form_vitals (pid, weight) VALUES (?, ?)", [$pid, $sess]);
