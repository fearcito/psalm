<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Closure;
use Throwable;

use function array_slice;
use function ceil;
use function hrtime;
use function in_array;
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
     * @psalm-capabilities read-props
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
        $containerCleanup = [];
        $composeCleanup = [];
        $artifactCleanup = [];
        $networkCleanup = [];
        foreach ($cleanup as $command) {
            if (($command[0] ?? null) === 'docker' && ($command[1] ?? null) === 'rm') {
                $containerCleanup[] = $command;
            } elseif (($command[0] ?? null) === 'docker'
                && ($command[1] ?? null) === 'compose'
                && in_array('down', $command, true)
            ) {
                $composeCleanup[] = $command;
            } elseif (($command[0] ?? null) === 'docker'
                && ($command[1] ?? null) === 'network'
                && ($command[2] ?? null) === 'rm'
            ) {
                $networkCleanup[] = $command;
            } else {
                $artifactCleanup[] = $command;
            }
        }
        $this->pendingCleanup = [
            ...$containerCleanup,
            ...$composeCleanup,
            ...$artifactCleanup,
            ...$networkCleanup,
        ];
    }

    public function stop(?int $deadline = null): void
    {
        if ($this->stopped) {
            return;
        }
        $pending = [];
        if ($deadline === null) {
            $deadline = $this->cleanupDeadline ?? hrtime(true) + $this->cleanupTimeout * 1_000_000_000;
        } else {
            $this->cleanupDeadline = $deadline;
        }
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
