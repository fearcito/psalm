<?php

if (!isset($_SERVER['HTTP_X_APP_READY'])) {
    echo 'application ready';
    exit;
}

echo file_get_contents($_GET['first']);
echo file_get_contents($_GET['second']);
echo file_get_contents($_GET['third']);
echo file_get_contents($_GET['fourth']);
echo file_get_contents($_GET['fifth']);
