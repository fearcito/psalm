<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

/**
 * @internal
 * @psalm-immutable
 */
final class ProcessOutput
{
    public function __construct(
        public readonly string $contents,
        public readonly int $bytes,
        public readonly string $sha256,
        public readonly bool $truncated,
        public readonly ?string $log,
    ) {
    }
}
