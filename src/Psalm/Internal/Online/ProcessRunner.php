<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Amp\CancelledException;
use Amp\Process\ProcessException;
use Amp\TimeoutCancellation;
use Psalm\Internal\Mcp\ProcessGroup;
use RuntimeException;

use function Amp\ByteStream\buffer;
use function Amp\async;
use function implode;

/** @internal */
final class ProcessRunner
{
    public function __construct(private readonly ?RunWindow $runWindow = null)
    {
    }

    /**
     * @param non-empty-list<string> $command
     * @param array<string, string> $environment
     */
    public function run(
        array $command,
        string $directory,
        int $timeout,
        array $environment = [],
        bool $ignoreRunDeadline = false,
    ): ProcessResult {
        $effectiveTimeout = $ignoreRunDeadline || $this->runWindow === null
            ? $timeout
            : $this->runWindow->limitTimeout($timeout);
        $running = $this->start($command, $directory, $environment);

        try {
            return $running->join(new TimeoutCancellation($effectiveTimeout));
        } catch (CancelledException $e) {
            if (!$ignoreRunDeadline && $this->runWindow?->expired()) {
                throw new RunDeadlineReached(
                    'The psalm online run deadline was reached while running: ' . implode(' ', $command),
                    0,
                    $e,
                );
            }
            throw new RuntimeException('Command timed out: ' . implode(' ', $command), 0, $e);
        }
    }

    /**
     * @param non-empty-list<string> $command
     * @param array<string, string> $environment
     */
    public function start(
        array $command,
        string $directory,
        array $environment = [],
    ): ManagedProcess {
        try {
            $process = ProcessGroup::start($command, $directory, $environment);
        } catch (ProcessException $e) {
            throw new RuntimeException('Could not start ' . implode(' ', $command) . ': ' . $e->getMessage(), 0, $e);
        }

        $process->getStdin()->close();

        return new ManagedProcess(
            $process,
            async(static fn(): string => buffer($process->getStdout())),
            async(static fn(): string => buffer($process->getStderr())),
        );
    }
}
