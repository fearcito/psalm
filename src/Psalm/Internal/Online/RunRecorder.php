<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Closure;
use RuntimeException;
use Throwable;

use function array_slice;
use function basename;
use function bin2hex;
use function chmod;
use function count;
use function dirname;
use function error_get_last;
use function explode;
use function file_put_contents;
use function function_exists;
use function gmdate;
use function hrtime;
use function intdiv;
use function is_array;
use function json_encode;
use function pcntl_async_signals;
use function pcntl_signal;
use function preg_match;
use function random_bytes;
use function register_shutdown_function;
use function rename;
use function round;
use function str_contains;
use function str_pad;
use function str_repeat;
use function str_starts_with;
use function strlen;
use function substr;

use const FILE_APPEND;
use const JSON_INVALID_UTF8_SUBSTITUTE;
use const JSON_PRETTY_PRINT;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const LOCK_EX;
use const SIGINT;
use const SIGTERM;
use const STR_PAD_LEFT;

/** @internal */
final class RunRecorder
{
    private readonly string $events;
    private readonly int $startedAt;
    private int $sequence = 0;
    private int $processSequence = 0;
    private int $diagnosticSequence = 0;
    private bool $finished = false;
    private ?int $interruptedSignal = null;
    private string $reservedMemory;

    /** @var array<string, mixed>|null */
    private ?array $latestCheckpoint = null;

    /** @var list<array{id: string, reason_code: string, class: string, message: string, artifact: string}> */
    private array $recordedDiagnostics = [];

    public function __construct(public readonly string $directory)
    {
        RepositoryManager::makeDirectory($directory);
        chmod($directory, 0700);
        $this->events = $directory . '/events.ndjson';
        RepositoryManager::makeDirectory($directory . '/processes');
        RepositoryManager::makeDirectory($directory . '/diagnostics');
        $this->startedAt = hrtime(true);
        $this->reservedMemory = str_repeat('x', 1_048_576);
        if (file_put_contents($this->events, '') === false || !chmod($this->events, 0600)) {
            throw new RuntimeException('Could not create the durable event log');
        }
    }

    /** @param array<string, mixed> $context */
    public function event(string $event, array $context = []): void
    {
        $record = [
            'schema' => 'psalm-online/event/v1',
            'sequence' => ++$this->sequence,
            'recorded_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'elapsed_ms' => $this->elapsedMilliseconds(),
            'event' => $event,
            ...$context,
        ];
        $json = json_encode(
            $record,
            JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR,
        ) . "\n";
        if (file_put_contents($this->events, $json, FILE_APPEND | LOCK_EX) === false) {
            throw new RuntimeException('Could not append to the durable event log');
        }
    }

    /** @param array<string, mixed> $document */
    public function checkpoint(array $document): void
    {
        if ($this->finished) {
            return;
        }
        $this->latestCheckpoint = $document;
        $this->writeJsonAtomic('run.partial.json', $document);
    }

    /** @param array<string, mixed> $progress */
    public function progress(array $progress): void
    {
        $document = $this->latestCheckpoint ?? ['schema' => 'psalm-online/v1', 'status' => 'running'];
        $document['progress'] = $progress;
        $this->checkpoint($document);
    }

    /** @param array<string, mixed> $document */
    public function finish(array $document): void
    {
        $this->writeJsonAtomic('run.partial.json', $document);
        $this->writeJsonAtomic('run.json', $document);
        $this->latestCheckpoint = $document;
        $this->finished = true;
    }

    /** @param array<string, mixed> $document */
    public function writePublicReport(array $document): void
    {
        $this->writeJsonAtomic('report.json', $document);
    }

    public function fail(Throwable $throwable, string $reasonCode): void
    {
        $diagnostic = $this->diagnostic($throwable, $reasonCode);
        $document = $this->latestCheckpoint ?? ['schema' => 'psalm-online/v1'];
        $document['status'] = 'failed';
        $document['outcome_reason_code'] = $reasonCode;
        $diagnostics = is_array($document['diagnostics'] ?? null) ? $document['diagnostics'] : [];
        $diagnostics[] = $diagnostic;
        $document['diagnostics'] = $diagnostics;
        $this->event('run.failed', [
            'outcome' => 'failed',
            'reason_code' => $reasonCode,
            'diagnostic_id' => $diagnostic['id'],
        ]);
        $this->finish($document);
    }

    public function interrupt(int $signal): void
    {
        if ($this->finished) {
            return;
        }
        $checkpoint = $this->latestCheckpoint ?? ['schema' => 'psalm-online/v1'];
        $checkpoint['status'] = 'interrupted';
        $checkpoint['outcome_reason_code'] = 'run/signal';
        $checkpoint['signal'] = $signal;
        $this->checkpoint($checkpoint);
        $this->finished = true;
    }

    /**
     * @param non-empty-list<string> $command
     * @param list<string> $environmentKeys
     * @return array{id: string, stdout: string, stderr: string, stdout_log: string, stderr_log: string}
     */
    public function beginProcess(array $command, string $directory, int|float $timeout, array $environmentKeys): array
    {
        $id = 'process-' . str_pad((string) ++$this->processSequence, 6, '0', STR_PAD_LEFT);
        $stdoutLog = 'processes/' . $id . '.stdout.log';
        $stderrLog = 'processes/' . $id . '.stderr.log';
        $this->event('process.started', [
            'process_id' => $id,
            'command' => self::redactCommand($command),
            'working_directory' => $this->portablePath($directory),
            'timeout_seconds' => $timeout,
            'environment_keys' => $environmentKeys,
            'stdout_log' => $stdoutLog,
            'stderr_log' => $stderrLog,
        ]);

        return [
            'id' => $id,
            'stdout' => $this->directory . '/' . $stdoutLog,
            'stderr' => $this->directory . '/' . $stderrLog,
            'stdout_log' => $stdoutLog,
            'stderr_log' => $stderrLog,
        ];
    }

    /** @param array<string, mixed> $context */
    public function finishProcess(string $id, array $context): void
    {
        $this->event('process.finished', ['process_id' => $id, ...$context]);
    }

    /** @return array{id: string, reason_code: string, class: string, message: string, artifact: string} */
    public function diagnostic(Throwable $throwable, string $reasonCode): array
    {
        $id = 'diagnostic-' . str_pad((string) ++$this->diagnosticSequence, 6, '0', STR_PAD_LEFT);
        $artifact = 'diagnostics/' . $id . '.json';
        $chain = [];
        $current = $throwable;
        while ($current !== null && count($chain) < 8) {
            $chain[] = [
                'class' => $current::class,
                'message' => self::bound($current->getMessage(), 4_000),
                'code' => $current->getCode(),
                'file' => $current->getFile(),
                'line' => $current->getLine(),
                'trace' => self::trace($current),
            ];
            $current = $current->getPrevious();
        }
        $this->writeJsonAtomic($artifact, [
            'schema' => 'psalm-online/diagnostic/v1',
            'id' => $id,
            'reason_code' => $reasonCode,
            'exceptions' => $chain,
        ]);
        $diagnostic = [
            'id' => $id,
            'reason_code' => $reasonCode,
            'class' => $throwable::class,
            'message' => self::bound($throwable->getMessage(), 1_000),
            'artifact' => $artifact,
        ];
        $this->recordedDiagnostics[] = $diagnostic;
        $this->event('diagnostic.recorded', $diagnostic);
        return $diagnostic;
    }

    /** @return list<array<string, mixed>> */
    public function diagnostics(): array
    {
        return $this->recordedDiagnostics;
    }

    /** @param Closure(int): void $onInterrupted */
    public function installFailureHandlers(Closure $onInterrupted): void
    {
        register_shutdown_function(function (): void {
            if ($this->reservedMemory !== '') {
                $this->reservedMemory = '';
            }
            if ($this->finished) {
                return;
            }
            if ($this->interruptedSignal !== null) {
                try {
                    $this->interrupt($this->interruptedSignal);
                } catch (Throwable) {
                }
                return;
            }
            $error = error_get_last();
            $context = ['outcome' => 'failed', 'reason_code' => 'run/abnormal-shutdown'];
            if (is_array($error)) {
                $context['error'] = [
                    'type' => $error['type'],
                    'message' => self::bound($error['message'], 1_000),
                    'file' => basename($error['file']),
                    'line' => $error['line'],
                ];
            }
            try {
                $this->event('run.abnormal_shutdown', $context);
                $checkpoint = $this->latestCheckpoint ?? ['schema' => 'psalm-online/v1'];
                $checkpoint['status'] = 'failed';
                $checkpoint['outcome_reason_code'] = 'run/abnormal-shutdown';
                $this->checkpoint($checkpoint);
            } catch (Throwable) {
            }
        });

        if (!function_exists('pcntl_async_signals') || !function_exists('pcntl_signal')) {
            return;
        }
        pcntl_async_signals(true);
        foreach ([SIGINT, SIGTERM] as $signal) {
            pcntl_signal($signal, function (int $received) use ($onInterrupted): never {
                $this->interruptedSignal = $received;
                $this->event('run.interrupted', [
                    'outcome' => 'interrupted',
                    'reason_code' => 'run/signal',
                    'signal' => $received,
                ]);
                $onInterrupted($received);
                throw new RunInterrupted($received);
            });
        }
    }

    public function elapsedMilliseconds(): int
    {
        return (int) round((hrtime(true) - $this->startedAt) / 1_000_000);
    }

    /** @psalm-capabilities read-props */
    public function portablePath(string $path): string
    {
        if ($path === $this->directory) {
            return '.';
        }
        if (str_starts_with($path, $this->directory . '/')) {
            return substr($path, strlen($this->directory) + 1);
        }
        return '<external>/' . basename($path);
    }

    /**
     * @param non-empty-list<string> $command
     * @return non-empty-list<string>
     * @psalm-pure
     */
    private static function redactCommand(array $command): array
    {
        $redacted = [];
        $redactNext = false;
        foreach ($command as $argument) {
            if ($redactNext) {
                $redacted[] = '<redacted>';
                $redactNext = false;
                continue;
            }
            if (preg_match(
                '/^(--?(?:password|passwd|token|secret|api[-_]?key|authorization))(?:=|$)/i',
                $argument,
            ) === 1) {
                if (str_contains($argument, '=')) {
                    [$name] = explode('=', $argument, 2);
                    $redacted[] = $name . '=<redacted>';
                } else {
                    $redacted[] = $argument;
                    $redactNext = true;
                }
                continue;
            }
            $redacted[] = self::bound($argument, 2_000);
        }
        /** @var non-empty-list<string> */
        return $redacted;
    }

    /** @param array<string, mixed> $document */
    private function writeJsonAtomic(string $relative, array $document): void
    {
        $path = $this->directory . '/' . $relative;
        RepositoryManager::makeDirectory(dirname($path));
        $temporary = $path . '.tmp-' . bin2hex(random_bytes(6));
        $json = json_encode(
            $document,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR,
        ) . "\n";
        if (file_put_contents($temporary, $json, LOCK_EX) === false
            || !chmod($temporary, 0600)
            || !rename($temporary, $path)
        ) {
            throw new RuntimeException('Could not atomically write ' . $relative);
        }
    }

    /** @psalm-pure */
    private static function bound(string $value, int $limit): string
    {
        if (strlen($value) <= $limit) {
            return $value;
        }

        $marker = "\n… [truncated] …\n";
        $available = $limit - strlen($marker);
        $head = intdiv($available, 2);
        return substr($value, 0, $head) . $marker . substr($value, -($available - $head));
    }

    /**
     * @return list<array{class?: string, type?: string, function?: string, file?: string, line?: int}>
     * @psalm-pure
     */
    private static function trace(Throwable $throwable): array
    {
        $frames = [];
        foreach (array_slice($throwable->getTrace(), 0, 128) as $frame) {
            $safe = [];
            if (isset($frame['function'])) {
                $safe['function'] = $frame['function'];
            }
            if (isset($frame['class'])) {
                $safe['class'] = $frame['class'];
            }
            if (isset($frame['type'])) {
                $safe['type'] = $frame['type'];
            }
            if (isset($frame['file'])) {
                $safe['file'] = $frame['file'];
            }
            if (isset($frame['line'])) {
                $safe['line'] = $frame['line'];
            }
            $frames[] = $safe;
        }
        return $frames;
    }
}
