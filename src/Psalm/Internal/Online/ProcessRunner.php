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
    /**
     * @param non-empty-list<string> $command
     * @param array<string, string> $environment
     */
    public function run(
        array $command,
        string $directory,
        int $timeout,
        array $environment = [],
    ): ProcessResult {
        $running = $this->start($command, $directory, $environment);

        try {
            return $running->join(new TimeoutCancellation($timeout));
        } catch (CancelledException $e) {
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
