<?php

declare(strict_types=1);

$error = 'Invalid employee <strong>' . ($_POST['employee_id'] ?? '') . '</strong>';
?>
<div class="alert">
    <i class="warning"></i><?= $error ?>
    <button type="button">Close</button>
</div>
