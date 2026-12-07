<?php

declare(strict_types=1);

$database = new SQLite3(':memory:');
$database->exec('CREATE TABLE users (name TEXT NOT NULL)');
$database->exec("INSERT INTO users VALUES ('alice'), ('bob')");
$name = $_GET['name'];
echo (string) $database->querySingle("SELECT COUNT(*) FROM users WHERE name = '$name'");
