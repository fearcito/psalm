<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Amp\Cancellation;
use Amp\CancelledException;
use Amp\Future;
use Amp\Process\Process;
use Psalm\Internal\Mcp\ProcessGroup;

use function hrtime;
use function round;

/** @internal */
final class ManagedProcess
{
    /**
     * @param Future<ProcessOutput> $stdout
     * @param Future<ProcessOutput> $stderr
     */
    public function __construct(
        private readonly Process $process,
        private readonly Future $stdout,
        private readonly Future $stderr,
        private readonly int $startedAt,
    ) {
    }

    public function join(?Cancellation $cancellation = null): ProcessResult
    {
        try {
            $exit_code = $this->process->join($cancellation);
            $stdout = $this->stdout->await($cancellation);
            $stderr = $this->stderr->await($cancellation);
        } catch (CancelledException $e) {
            ProcessGroup::kill($this->process);
            $this->stdout->ignore();
            $this->stderr->ignore();
            throw $e;
        }

        return new ProcessResult(
            $exit_code,
            $stdout->contents,
            $stderr->contents,
            (int) round((hrtime(true) - $this->startedAt) / 1_000_000),
            $stdout->bytes,
            $stderr->bytes,
            $stdout->sha256,
            $stderr->sha256,
            $stdout->truncated,
            $stderr->truncated,
            $stdout->log,
            $stderr->log,
        );
    }

    public function stop(): void
    {
        if ($this->process->isRunning()) {
            ProcessGroup::kill($this->process);
        }
        $this->stdout->ignore();
        $this->stderr->ignore();
    }
}
