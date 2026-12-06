<?php

if (isset($_POST['Submit'])) {
    $host = $_REQUEST['host'];
    echo shell_exec("printf '%s' " . $host);
}
