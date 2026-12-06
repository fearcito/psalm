<?php

$host = str_replace(';', '', $_GET['host']);
echo shell_exec("printf '%s' " . $host);
