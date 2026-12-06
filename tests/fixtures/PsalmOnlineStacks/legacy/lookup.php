<?php

function legacy_connect()
{
    return mysql_connect('localhost', 'root', '');
}

echo shell_exec("printf '%s' " . $_GET['host']);
