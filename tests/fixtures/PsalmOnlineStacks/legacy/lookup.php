<?php

function legacy_connect()
{
    return mysql_connect('localhost', 'root', '');
}

class LegacyDriver
{
    public function mysql_connect()
    {
    }
}

echo shell_exec("printf '%s' " . $_GET['host']);
