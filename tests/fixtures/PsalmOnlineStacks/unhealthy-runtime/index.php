<?php

if (!isset($_SERVER['HTTP_X_APP_READY'])) {
    http_response_code(503);
    exit;
}

echo file_get_contents($_GET['first']);
echo file_get_contents($_GET['second']);
echo file_get_contents($_GET['third']);
echo file_get_contents($_GET['fourth']);
echo file_get_contents($_GET['fifth']);
