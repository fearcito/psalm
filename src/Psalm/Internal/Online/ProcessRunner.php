<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Amp\ByteStream\ReadableStream;
use Amp\Cancellation;
use Amp\CancelledException;
use Amp\CompositeCancellation;
use Amp\DeferredCancellation;
use Amp\Process\ProcessException;
use Amp\TimeoutCancellation;
use Psalm\Internal\Mcp\ProcessGroup;
use RuntimeException;
use Throwable;

use function Amp\async;
use function array_keys;
use function chmod;
use function fclose;
use function fopen;
use function fwrite;
use function hash_final;
use function hash_init;
use function hash_update;
use function hrtime;
use function implode;
use function is_resource;
use function spl_object_id;
use function strlen;
use function substr;

/** @internal */
final class ProcessRunner
{
    private const MAX_CAPTURE_BYTES = 4_000_000;

    /** @var array<int, ManagedProcess> */
    private array $active = [];
    private ?int $interruptedSignal = null;
    private bool $deadlineReached = false;
    private readonly DeferredCancellation $interruptCancellation;

    public function __construct(
        private readonly ?RunWindow $runWindow = null,
        private readonly ?RunRecorder $recorder = null,
    ) {
        $this->interruptCancellation = new DeferredCancellation();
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
        ?string $input = null,
    ): ProcessResult {
        if (!$ignoreRunDeadline) {
            if ($this->interruptedSignal !== null) {
                throw new RunInterrupted($this->interruptedSignal);
            }
            if ($this->deadlineReached) {
                throw new RunDeadlineReached('The psalm online run deadline was reached');
            }
        }
        $effectiveTimeout = $ignoreRunDeadline || $this->runWindow === null
            ? $timeout
            : $this->runWindow->limitTimeout($timeout);
        $capture = $this->recorder?->beginProcess(
            $command,
            $directory,
            $effectiveTimeout,
            array_keys($environment),
        );
        try {
            $running = $this->start(
                $command,
                $directory,
                $environment,
                $capture['stdout'] ?? null,
                $capture['stderr'] ?? null,
                $capture['stdout_log'] ?? null,
                $capture['stderr_log'] ?? null,
                $input,
                $ignoreRunDeadline,
            );
            $processId = spl_object_id($running);
        } catch (Throwable $e) {
            if ($capture !== null) {
                $this->recorder?->finishProcess($capture['id'], [
                    'outcome' => match (true) {
                        $e instanceof RunInterrupted => 'interrupted',
                        $e instanceof RunDeadlineReached => 'deadline-reached',
                        default => 'start-failed',
                    },
                    'reason_code' => match (true) {
                        $e instanceof RunInterrupted => 'run/signal',
                        $e instanceof RunDeadlineReached => 'run/deadline-reached',
                        default => 'process/start-failed',
                    },
                    'error_class' => $e::class,
                ]);
            }
            throw $e;
        }

        try {
            try {
                $timeoutCancellation = new TimeoutCancellation($effectiveTimeout);
                $cancellation = $ignoreRunDeadline
                    ? $timeoutCancellation
                    : new CompositeCancellation(
                        $timeoutCancellation,
                        $this->interruptCancellation->getCancellation(),
                    );
                $result = $running->join($cancellation);
                if ($capture !== null) {
                    $this->recorder?->finishProcess($capture['id'], self::resultMetadata($result));
                }
                return $result;
            } catch (CancelledException $e) {
                $previous = $e->getPrevious();
                if ($previous instanceof RunInterrupted || $previous instanceof RunDeadlineReached) {
                    throw $previous;
                }
                $deadlineReached = !$ignoreRunDeadline && $this->runWindow?->expired() === true;
                if ($capture !== null) {
                    $this->recorder?->finishProcess($capture['id'], [
                        'outcome' => $deadlineReached ? 'deadline-reached' : 'timed-out',
                        'reason_code' => $deadlineReached ? 'run/deadline-reached' : 'process/timeout',
                    ]);
                }
                if ($deadlineReached) {
                    throw new RunDeadlineReached(
                        'The psalm online run deadline was reached while running: ' . implode(' ', $command),
                        0,
                        $e,
                    );
                }
                throw new RuntimeException('Command timed out: ' . implode(' ', $command), 0, $e);
            }
        } catch (Throwable $e) {
            if ($capture !== null && !($e->getPrevious() instanceof CancelledException)) {
                if ($e instanceof RunInterrupted) {
                    try {
                        $running->stop();
                    } catch (Throwable) {
                    }
                    $this->recorder?->finishProcess($capture['id'], [
                        'outcome' => 'interrupted',
                        'reason_code' => 'run/signal',
                    ]);
                } elseif ($e instanceof RunDeadlineReached) {
                    $this->recorder?->finishProcess($capture['id'], [
                        'outcome' => 'deadline-reached',
                        'reason_code' => 'run/deadline-reached',
                    ]);
                } else {
                    $this->recorder?->finishProcess($capture['id'], [
                        'outcome' => 'failed',
                        'reason_code' => 'process/failed',
                        'error_class' => $e::class,
                    ]);
                }
            }
            throw $e;
        } finally {
            unset($this->active[$processId]);
        }
    }

    public function stopAll(?int $signal = null): void
    {
        if ($signal !== null) {
            $this->interruptedSignal = $signal;
            $this->interruptCancellation->cancel(new RunInterrupted($signal));
        }
        foreach ($this->active as $process) {
            try {
                $process->stop();
            } catch (Throwable) {
            }
        }
    }

    public function stopForDeadline(): void
    {
        $this->deadlineReached = true;
        $this->interruptCancellation->cancel(
            new RunDeadlineReached('The psalm online run deadline was reached'),
        );
        $this->stopAll();
    }

    /** @psalm-capabilities read-props */
    public function cancellation(): Cancellation
    {
        return $this->interruptCancellation->getCancellation();
    }

    /**
     * @param non-empty-list<string> $command
     * @param array<string, string> $environment
     */
    public function start(
        array $command,
        string $directory,
        array $environment = [],
        ?string $stdoutPath = null,
        ?string $stderrPath = null,
        ?string $stdoutLog = null,
        ?string $stderrLog = null,
        ?string $input = null,
        bool $allowAfterInterrupt = false,
    ): ManagedProcess {
        if (!$allowAfterInterrupt) {
            if ($this->interruptedSignal !== null) {
                throw new RunInterrupted($this->interruptedSignal);
            }
            if ($this->deadlineReached) {
                throw new RunDeadlineReached('The psalm online run deadline was reached');
            }
        }
        $process = null;
        $processId = null;
        try {
            try {
                $process = ProcessGroup::start(
                    $command,
                    $directory,
                    $environment,
                    $allowAfterInterrupt ? null : $this->interruptCancellation->getCancellation(),
                );
            } catch (ProcessException $e) {
                throw new RuntimeException(
                    'Could not start ' . implode(' ', $command) . ': ' . $e->getMessage(),
                    0,
                    $e,
                );
            } catch (CancelledException $e) {
                $previous = $e->getPrevious();
                if ($previous instanceof RunInterrupted || $previous instanceof RunDeadlineReached) {
                    throw $previous;
                }
                throw $e;
            }

            $managed = new ManagedProcess(
                $process,
                async(self::capture(...), $process->getStdout(), $stdoutPath, $stdoutLog),
                async(self::capture(...), $process->getStderr(), $stderrPath, $stderrLog),
                hrtime(true),
            );
            $processId = spl_object_id($managed);
            $this->active[$processId] = $managed;
        } catch (Throwable $e) {
            if ($processId !== null) {
                unset($this->active[$processId]);
            }
            if ($process !== null) {
                try {
                    ProcessGroup::kill($process);
                } catch (Throwable) {
                }
            }
            throw $e;
        }
        try {
            if ($input !== null) {
                $process->getStdin()->write($input);
            }
            $process->getStdin()->close();
        } catch (Throwable $e) {
            try {
                $managed->stop();
            } catch (Throwable) {
            }
            unset($this->active[$processId]);
            throw $e;
        }

        return $managed;
    }

    private static function capture(ReadableStream $stream, ?string $path, ?string $portablePath): ProcessOutput
    {
        $handle = $path === null ? null : fopen($path, 'wb');
        if ($path !== null && is_resource($handle)) {
            chmod($path, 0600);
        }
        $contents = '';
        $bytes = 0;
        $logged = 0;
        $hash = hash_init('sha256');
        try {
            while (($chunk = $stream->read()) !== null) {
                $length = strlen($chunk);
                $bytes += $length;
                hash_update($hash, $chunk);
                $contents .= $chunk;
                if (strlen($contents) > self::MAX_CAPTURE_BYTES) {
                    $contents = substr($contents, -self::MAX_CAPTURE_BYTES);
                }
                if (is_resource($handle) && $logged < self::MAX_CAPTURE_BYTES) {
                    $write = substr($chunk, 0, self::MAX_CAPTURE_BYTES - $logged);
                    if ($write !== '') {
                        $written = fwrite($handle, $write);
                        if ($written !== false) {
                            $logged += $written;
                        }
                    }
                }
            }
        } finally {
            if (is_resource($handle)) {
                fclose($handle);
            }
        }

        return new ProcessOutput(
            $contents,
            $bytes,
            hash_final($hash),
            $bytes > self::MAX_CAPTURE_BYTES,
            $portablePath,
        );
    }

    /**
     * @return array<string, int|string|bool|null>
     * @psalm-pure
     */
    private static function resultMetadata(ProcessResult $result): array
    {
        return [
            'outcome' => $result->exitCode === 0 ? 'success' : 'nonzero-exit',
            'reason_code' => $result->exitCode === 0 ? null : 'process/nonzero-exit',
            'exit_code' => $result->exitCode,
            'duration_ms' => $result->durationMilliseconds,
            'stdout_bytes' => $result->stdoutBytes,
            'stderr_bytes' => $result->stderrBytes,
            'stdout_sha256' => $result->stdoutSha256,
            'stderr_sha256' => $result->stderrSha256,
            'stdout_truncated' => $result->stdoutTruncated,
            'stderr_truncated' => $result->stderrTruncated,
            'stdout_log' => $result->stdoutLog,
            'stderr_log' => $result->stderrLog,
        ];
    }
}
