<?php

declare(strict_types=1);

file_put_contents($_GET['path'], 'written by the application');
echo 'written';
