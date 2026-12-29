<?php
require_once("../../globals.php");
sqlInsert(<<<'SQL'
INSERT INTO form_vitals (pid, weight) VALUES (?, ?)
SQL
, [$_GET['pid'], $_GET['weight']]);
