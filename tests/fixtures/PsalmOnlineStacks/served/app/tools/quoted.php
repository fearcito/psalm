<?php

$host = $_GET['host'];
echo shell_exec("printf '%s' \"$host\"");
