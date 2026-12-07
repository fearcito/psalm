<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use InvalidArgumentException;

use function array_shift;
use function ctype_digit;
use function getcwd;
use function is_string;
use function max;
use function str_contains;
use function str_starts_with;
use function strpos;
use function substr;

/** @internal */
final class Options
{
    /**
     * @param list<string> $repositories
     */
    private function __construct(
        public readonly array $repositories,
        public readonly ?string $repositoriesFile,
        public readonly string $since,
        public readonly int $limit,
        public readonly string $outputDirectory,
        public readonly int $scanTimeout,
        public readonly int $buildTimeout,
        public readonly int $verifyTimeout,
        public readonly ?int $runMinutes,
        public readonly int $runDrainMinutes,
        public readonly bool $staticOnly,
        public readonly bool $fix,
        public readonly bool $satoriSync,
        public readonly string $satoriCli,
        public readonly ?string $satoriProfile,
        public readonly bool $progress,
        public readonly bool $help,
    ) {
    }

    /**
     * @param list<string> $arguments
     */
    public static function parse(array $arguments): self
    {
        array_shift($arguments);
        if (($arguments[0] ?? null) === 'online') {
            array_shift($arguments);
        }

        $repositories = [];
        $repositories_file = null;
        $since = '24h';
        $limit = 20;
        $output = null;
        $scan_timeout = 300;
        $build_timeout = 600;
        $verify_timeout = 30;
        $run_minutes = null;
        $run_drain_minutes = 15;
        $static_only = false;
        $fix = true;
        $satori_sync = false;
        $satori_cli = 'satori-v2';
        $satori_profile = null;
        $progress = true;
        $help = false;

        while ($arguments !== []) {
            $argument = array_shift($arguments);
            $split = self::split($argument);
            $name = $split[0];
            $inline = $split[1];

            switch ($name) {
                case '--repo':
                    $repositories[] = self::value($name, $inline, $arguments);
                    break;

                case '--repos-file':
                    $repositories_file = self::value($name, $inline, $arguments);
                    break;

                case '--since':
                    $since = self::value($name, $inline, $arguments);
                    break;

                case '--limit':
                    $limit = self::positiveInteger($name, self::value($name, $inline, $arguments));
                    break;

                case '--out':
                    $output = self::value($name, $inline, $arguments);
                    break;

                case '--scan-timeout':
                    $scan_timeout = self::positiveInteger($name, self::value($name, $inline, $arguments));
                    break;

                case '--verify-timeout':
                    $verify_timeout = self::positiveInteger($name, self::value($name, $inline, $arguments));
                    break;

                case '--build-timeout':
                    $build_timeout = self::positiveInteger($name, self::value($name, $inline, $arguments));
                    break;

                case '--run-minutes':
                    $run_minutes = self::positiveInteger($name, self::value($name, $inline, $arguments));
                    break;

                case '--run-drain-minutes':
                    $run_drain_minutes = self::positiveInteger($name, self::value($name, $inline, $arguments));
                    break;

                case '--no-fix':
                    $fix = false;
                    break;

                case '--static-only':
                    $static_only = true;
                    $fix = false;
                    break;

                case '--satori-sync':
                    $satori_sync = true;
                    break;

                case '--satori-cli':
                    $satori_cli = self::value($name, $inline, $arguments);
                    break;

                case '--satori-profile':
                    $satori_profile = self::value($name, $inline, $arguments);
                    break;

                case '--no-progress':
                    $progress = false;
                    break;

                case '-h':
                case '--help':
                    $help = true;
                    break;

                default:
                    throw new InvalidArgumentException('Unknown psalm online option: ' . $argument);
            }
        }

        if ($output === null) {
            $cwd = getcwd();
            if (!is_string($cwd)) {
                throw new InvalidArgumentException('Could not determine the current directory');
            }
            $output = $cwd . '/runs/psalm-online';
        }

        if ($run_minutes !== null && $run_drain_minutes >= $run_minutes) {
            throw new InvalidArgumentException('--run-drain-minutes must be smaller than --run-minutes');
        }

        return new self(
            $repositories,
            $repositories_file,
            $since,
            max(1, $limit),
            $output,
            $scan_timeout,
            $build_timeout,
            $verify_timeout,
            $run_minutes,
            $run_drain_minutes,
            $static_only,
            $fix,
            $satori_sync,
            $satori_cli,
            $satori_profile,
            $progress,
            $help,
        );
    }

    /**
     * @return array{0: string, 1: ?string}
     * @psalm-pure
     */
    private static function split(string $argument): array
    {
        if (!str_starts_with($argument, '--') || !str_contains($argument, '=')) {
            return [$argument, null];
        }

        $position = strpos($argument, '=');
        if ($position === false) {
            return [$argument, null];
        }

        return [substr($argument, 0, $position), substr($argument, $position + 1)];
    }

    /**
     * @param list<string> $remaining
     * @psalm-capabilities write-refs
     * @psalm-taint-escape file
     * @psalm-taint-escape has_quotes
     * @psalm-taint-escape html
     * @psalm-taint-escape shell
     * @psalm-taint-escape ssrf
     * @psalm-taint-escape url_component
     * @psalm-taint-escape url_path
     */
    private static function value(string $name, ?string $inline, array &$remaining): string
    {
        if ($inline !== null && $inline !== '') {
            return $inline;
        }

        if ($remaining === []) {
            throw new InvalidArgumentException($name . ' requires a value');
        }

        $value = array_shift($remaining);
        if ($value === '' || str_starts_with($value, '--')) {
            throw new InvalidArgumentException($name . ' requires a value');
        }

        return $value;
    }

    /** @psalm-pure */
    private static function positiveInteger(string $name, string $value): int
    {
        if (!ctype_digit($value) || (int) $value < 1) {
            throw new InvalidArgumentException($name . ' requires a positive integer');
        }

        return (int) $value;
    }
}
