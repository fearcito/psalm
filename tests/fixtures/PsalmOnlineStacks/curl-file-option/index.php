<?php

declare(strict_types=1);

$handle = curl_init();
curl_setopt_array($handle, [
    CURLOPT_URL => 'http://127.0.0.1:1/',
    CURLOPT_COOKIEFILE => $_GET['path'] ?? '',
    CURLOPT_CONNECTTIMEOUT_MS => 100,
    CURLOPT_NOBODY => true,
]);
curl_exec($handle);
