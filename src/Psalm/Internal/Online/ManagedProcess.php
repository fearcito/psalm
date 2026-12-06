<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Amp\Cancellation;
use Amp\CancelledException;
use Amp\Future;
use Amp\Process\Process;
use Psalm\Internal\Mcp\ProcessGroup;

/** @internal */
final class ManagedProcess
{
    /**
     * @param Future<string> $stdout
     * @param Future<string> $stderr
     */
    public function __construct(
        private readonly Process $process,
        private readonly Future $stdout,
        private readonly Future $stderr,
    ) {
    }

    public function join(?Cancellation $cancellation = null): ProcessResult
    {
        try {
            $exit_code = $this->process->join($cancellation);
        } catch (CancelledException $e) {
            ProcessGroup::kill($this->process);
            $this->stdout->ignore();
            $this->stderr->ignore();
            throw $e;
        }

        return new ProcessResult($exit_code, $this->stdout->await(), $this->stderr->await());
    }

    public function stop(): ProcessResult
    {
        if ($this->process->isRunning()) {
            ProcessGroup::kill($this->process);
        }

        return $this->join();
    }
}
