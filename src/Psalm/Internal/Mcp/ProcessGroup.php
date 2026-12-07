<?php

declare(strict_types=1);

namespace Psalm\Internal\Mcp;

use Amp\Cancellation;
use Amp\Process\Process;

use function array_replace;
use function function_exists;
use function getenv;
use function posix_kill;
use function posix_setpgid;
use function putenv;

/**
 * Stops a process together with the ones it started: Psalm restarts itself without Xdebug in a child process, and
 * analyses in forked workers. Not on Windows, nor without the posix extension.
 *
 * NOTE: the commands use it before the autoloader is registered
 *
 * @internal
 */
final class ProcessGroup
{
    private const ENV = 'PSALM_MCP_PROCESS_GROUP';

    /**
     * Called by the started process
     */
    public static function enter(): void
    {
        if (getenv(self::ENV) !== '1' || !function_exists('posix_setpgid')) {
            return;
        }

        posix_setpgid(0, 0);
        // the processes it starts stay in the group
        putenv(self::ENV);
    }

    /**
     * @param list<string> $command
     * @param array<string, string> $environment
     * @psalm-taint-sink shell $command
     */
    public static function start(
        array $command,
        ?string $directory = null,
        array $environment = [],
        ?Cancellation $cancellation = null,
    ): Process {
        return Process::start(
            $command,
            $directory,
            array_replace([...getenv(), self::ENV => '1'], $environment),
            cancellation: $cancellation,
        );
    }

    public static function kill(Process $process): void
    {
        if (function_exists('posix_kill')) {
            @posix_kill(-$process->getPid(), 9);
        }

        $process->kill();
    }
}
