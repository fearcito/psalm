<?php

$path = $_GET['path'] ?? '/dev/null';
echo file_get_contents($path);
