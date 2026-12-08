<?php

declare(strict_types=1);

$output = fopen('php://output', 'wb');
fputcsv(
    $output,
    [$_GET['value'] ?? ''],
);
