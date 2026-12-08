<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Closure;
use Throwable;

use function array_slice;
use function ceil;
use function hrtime;
use function max;
use function min;
use function str_contains;

/** @internal */
final class RunningStack
{
    private const DEFAULT_CLEANUP_TIMEOUT = 10;

    private bool $stopped = false;
    private ?int $cleanupDeadline = null;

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
        private readonly int $cleanupTimeout = self::DEFAULT_CLEANUP_TIMEOUT,
    ) {
        $this->pendingCleanup = $cleanup;
    }

    public function stop(?int $deadline = null): void
    {
        if ($this->stopped) {
            return;
        }
        $pending = [];
        $deadline ??= hrtime(true) + $this->cleanupTimeout * 1_000_000_000;
        $this->cleanupDeadline = min($this->cleanupDeadline ?? $deadline, $deadline);
        $deadline = $this->cleanupDeadline;
        foreach ($this->pendingCleanup as $index => $command) {
            $remaining = (int) ceil(($deadline - hrtime(true)) / 1_000_000_000);
            if ($remaining <= 0) {
                $pending = [...$pending, ...array_slice($this->pendingCleanup, $index)];
                break;
            }
            try {
                $result = $this->processRunner->run(
                    $command,
                    '/',
                    min($this->timeout, max(1, $remaining)),
                    ignoreRunDeadline: true,
                );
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
