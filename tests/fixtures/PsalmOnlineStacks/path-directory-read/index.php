<?php

$path = $_GET['path'] ?? __DIR__;
foreach (scandir($path) as $entry) {
    echo htmlspecialchars($entry, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
