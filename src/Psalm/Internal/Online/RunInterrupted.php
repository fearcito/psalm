<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Exception;

/** @internal */
final class RunInterrupted extends Exception
{
    /** @psalm-capabilities read-props */
    public function __construct(public readonly int $signal)
    {
        parent::__construct('Psalm online was interrupted by signal ' . $signal);
    }
}
