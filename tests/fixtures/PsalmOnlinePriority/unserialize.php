<?php

declare(strict_types=1);

$value = unserialize($_GET['payload']);
echo is_object($value) ? get_class($value) : gettype($value);
