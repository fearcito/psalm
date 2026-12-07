<?php

declare(strict_types=1);

/**
 * @psalm-taint-sink nosql $filter
 * @return list<string>
 */
function find_users(mixed $filter): array
{
    if (is_array($filter) && isset($filter['$ne'])) {
        return ['admin'];
    }

    return $filter === 'admin' ? ['admin'] : [];
}

echo (string) count(find_users($_GET['user']));
