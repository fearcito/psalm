<?php

declare(strict_types=1);

$allowedCallables = ['strlen'];
echo (string) call_user_func($_GET['function'], $_GET['argument']);
