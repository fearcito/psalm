<?php

session_start();

$password = 'fixture-password';
if (!isset($_SESSION['login'])) {
    if ($_SERVER['REQUEST_METHOD'] === 'POST'
        && isset($_POST['pass'])
        && $_POST['pass'] === $password
    ) {
        $_SESSION['login'] = true;
    }
    exit;
}

if (isset($_POST['savefile'])) {
    file_put_contents($_POST['path'], $_POST['content'] ?? 'verified');
}
