<?php

$path = $_GET['path'] ?? __FILE__;
echo htmlspecialchars($path, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
echo file_get_contents($path);
