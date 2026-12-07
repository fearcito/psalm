<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

/** @internal */
final class RunningStack
{
    private bool $stopped = false;

    /**
     * @param non-empty-list<non-empty-list<string>> $cleanup
     * @param array<string, scalar|null> $metadata
     */
    public function __construct(
        private readonly ProcessRunner $processRunner,
        public readonly int $port,
        public readonly string $documentRoot,
        public readonly array $metadata,
        private readonly array $cleanup,
        private readonly int $timeout,
    ) {
    }

    public function stop(): void
    {
        if ($this->stopped) {
            return;
        }
        $this->stopped = true;

        foreach ($this->cleanup as $command) {
            try {
                $this->processRunner->run($command, '/', $this->timeout, ignoreRunDeadline: true);
            } catch (\Throwable) {
                // Cleanup is best-effort. The original build, launch, or verification error is authoritative.
            }
        }
    }
}
