<?php

declare(strict_types=1);

session_start();
if (isset($_POST['btn'])) {
    $_SESSION['combinacion'][$_SESSION['pulsaciones'] ?? 0] = $_POST['btn'];
    var_dump($_SESSION['combinacion']);
}
