<?php

declare(strict_types=1);

echo '<img src=' . htmlspecialchars($_GET['value'], ENT_QUOTES) . '>';
