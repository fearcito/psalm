<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

/**
 * @internal
 * @psalm-immutable
 */
final class ProcessResult
{
    public function __construct(
        public readonly int $exitCode,
        public readonly string $stdout,
        public readonly string $stderr,
        public readonly int $durationMilliseconds,
        public readonly int $stdoutBytes,
        public readonly int $stderrBytes,
        public readonly string $stdoutSha256,
        public readonly string $stderrSha256,
        public readonly bool $stdoutTruncated,
        public readonly bool $stderrTruncated,
        public readonly ?string $stdoutLog,
        public readonly ?string $stderrLog,
    ) {
    }
}
