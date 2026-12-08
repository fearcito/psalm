<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Closure;
use Throwable;

use function str_contains;

/** @internal */
final class RunningStack
{
    private bool $stopped = false;

    /** @var list<non-empty-list<string>> */
    private array $pendingCleanup;

    /**
     * @param non-empty-list<non-empty-list<string>> $cleanup
     * @param array<string, scalar|null> $metadata
     * @param null|Closure(self): void $onStopped
     */
    public function __construct(
        private readonly ProcessRunner $processRunner,
        public readonly int $port,
        public readonly string $documentRoot,
        public readonly array $metadata,
        array $cleanup,
        private readonly int $timeout,
        private readonly ?Closure $onStopped = null,
    ) {
        $this->pendingCleanup = $cleanup;
    }

    public function stop(): void
    {
        if ($this->stopped) {
            return;
        }
        $pending = [];
        foreach ($this->pendingCleanup as $command) {
            try {
                $result = $this->processRunner->run($command, '/', $this->timeout, ignoreRunDeadline: true);
                if ($result->exitCode !== 0
                    && !str_contains($result->stderr, 'No such')
                    && !str_contains($result->stdout, 'No such')
                ) {
                    $pending[] = $command;
                }
            } catch (Throwable) {
                $pending[] = $command;
            }
        }
        $this->pendingCleanup = $pending;
        $this->stopped = $pending === [];
        if ($this->stopped && $this->onStopped !== null) {
            ($this->onStopped)($this);
        }
    }

    public function isStopped(): bool
    {
        return $this->stopped;
    }
}
