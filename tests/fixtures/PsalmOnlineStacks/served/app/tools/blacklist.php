<?php

$host = $_GET['host'];
$host = str_replace(['&&', ';'], '', $host);
echo shell_exec("printf '%s' " . $host);
