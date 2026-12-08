<?php

$path = $_GET['path'] ?? __DIR__ . '/*';
foreach (glob($path) as $entry) {
    echo htmlspecialchars(basename($entry), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
