<?php

$page = $_GET['page'];
if (!strstr($page, 'file')) {
    echo 'ERROR: File not found!';
    exit;
}
?>
<div>
    <p><?php include($page); ?></p>
</div>
