<?php

declare(strict_types=1);

$argument = trim($_GET['argument']);
$command = "printf '%s' $argument";
echo shell_exec($command);
