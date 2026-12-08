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
        public readonly int $discoverySlices,
        public readonly int $limit,
        public readonly string $outputDirectory,
        public readonly int $scanTimeout,
        public readonly int $buildTimeout,
        public readonly int $verifyTimeout,
        public readonly int $staticParallel,
        public readonly int $parallelDeterministic,
        public readonly int $parallelSonnet,
        public readonly int $parallelDocker,
        public readonly int $maxCheckouts,
        public readonly int $minFreeDiskGb,
        public readonly string $sonnetModel,
        public readonly int $sonnetTimeout,
        public readonly bool $sonnetExplicitTargets,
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

        $state = new OnlineOptionsState();

        while ($arguments !== []) {
            $argument = array_shift($arguments);
            $split = self::split($argument);
            $name = $split[0];
            $inline = $split[1];

            if (self::parseInputOption(
                $name,
                $inline,
                $arguments,
                $state,
            ) || self::parseConcurrencyOption(
                $name,
                $inline,
                $arguments,
                $state,
            ) || self::parseTimingOption(
                $name,
                $inline,
                $arguments,
                $state,
            ) || self::parseFlagOption(
                $name,
                $inline,
                $arguments,
                $state,
            )) {
                continue;
            }
            throw new InvalidArgumentException('Unknown psalm online option: ' . $argument);
        }

        if ($state->discoverySlices > $state->limit) {
            throw new InvalidArgumentException('--limit must be at least --discovery-slices');
        }

        $output = self::validatedOutput(
            $state->output,
            $state->runMinutes,
            $state->runDrainMinutes,
            $state->parallelDeterministic,
            $state->parallelSonnet,
            $state->parallelDocker,
            $state->maxCheckouts,
        );

        return new self(
            $state->repositories,
            $state->repositoriesFile,
            $state->since,
            $state->discoverySlices,
            max(1, $state->limit),
            $output,
            $state->scanTimeout,
            $state->buildTimeout,
            $state->verifyTimeout,
            $state->staticParallel,
            $state->parallelDeterministic,
            $state->parallelSonnet,
            $state->parallelDocker,
            $state->maxCheckouts,
            $state->minFreeDiskGb,
            $state->sonnetModel,
            $state->sonnetTimeout,
            $state->sonnetExplicitTargets,
            $state->runMinutes,
            $state->runDrainMinutes,
            $state->staticOnly,
            $state->fix,
            $state->satoriSync,
            $state->satoriCli,
            $state->satoriProfile,
            $state->progress,
            $state->help,
        );
    }

    private static function validatedOutput(
        ?string $output,
        ?int $runMinutes,
        int $runDrainMinutes,
        int $parallelDeterministic,
        int $parallelSonnet,
        int $parallelDocker,
        int $maxCheckouts,
    ): string {
        if ($runMinutes !== null && $runDrainMinutes >= $runMinutes) {
            throw new InvalidArgumentException('--run-drain-minutes must be smaller than --run-minutes');
        }
        if ($parallelDeterministic + $parallelSonnet > $parallelDocker) {
            throw new InvalidArgumentException(
                '--parallel-deterministic plus --parallel-sonnet must not exceed --parallel-docker',
            );
        }
        if ($maxCheckouts < $parallelDocker) {
            throw new InvalidArgumentException('--max-checkouts must be at least --parallel-docker');
        }
        if ($output !== null) {
            return $output;
        }
        $cwd = getcwd();
        if (!is_string($cwd)) {
            throw new InvalidArgumentException('Could not determine the current directory');
        }
        return $cwd . '/runs/psalm-online';
    }

    /**
     * @param list<string> $arguments
     * @psalm-capabilities read-props|write-props|write-refs
     */
    private static function parseInputOption(
        string $name,
        ?string $inline,
        array &$arguments,
        OnlineOptionsState $state,
    ): bool {
        switch ($name) {
            case '--repo':
                $state->repositories[] = self::value($name, $inline, $arguments);
                return true;
            case '--repos-file':
                $state->repositoriesFile = self::value($name, $inline, $arguments);
                return true;
            case '--since':
                $state->since = self::value($name, $inline, $arguments);
                return true;
            case '--discovery-slices':
                $state->discoverySlices = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            case '--limit':
                $state->limit = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            case '--out':
                $state->output = self::value($name, $inline, $arguments);
                return true;
            default:
                return false;
        }
    }

    /**
     * @param list<string> $arguments
     * @psalm-capabilities write-props|write-refs
     */
    private static function parseConcurrencyOption(
        string $name,
        ?string $inline,
        array &$arguments,
        OnlineOptionsState $state,
    ): bool {
        switch ($name) {
            case '--static-parallel':
                $state->staticParallel = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            case '--parallel-deterministic':
                $state->parallelDeterministic = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            case '--parallel-sonnet':
                $state->parallelSonnet = self::nonNegativeInteger($name, self::value($name, $inline, $arguments));
                return true;
            case '--parallel-docker':
                $state->parallelDocker = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            case '--max-checkouts':
                $state->maxCheckouts = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            case '--min-free-disk-gb':
                $state->minFreeDiskGb = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            case '--sonnet-model':
                $state->sonnetModel = self::value($name, $inline, $arguments);
                return true;
            case '--sonnet-timeout':
                $state->sonnetTimeout = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            default:
                return false;
        }
    }

    /**
     * @param list<string> $arguments
     * @psalm-capabilities write-props|write-refs
     */
    private static function parseTimingOption(
        string $name,
        ?string $inline,
        array &$arguments,
        OnlineOptionsState $state,
    ): bool {
        switch ($name) {
            case '--scan-timeout':
                $state->scanTimeout = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            case '--build-timeout':
                $state->buildTimeout = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            case '--verify-timeout':
                $state->verifyTimeout = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            case '--run-minutes':
                $state->runMinutes = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            case '--run-drain-minutes':
                $state->runDrainMinutes = self::positiveInteger($name, self::value($name, $inline, $arguments));
                return true;
            default:
                return false;
        }
    }

    /**
     * @param list<string> $arguments
     * @psalm-capabilities write-props|write-refs
     */
    private static function parseFlagOption(
        string $name,
        ?string $inline,
        array &$arguments,
        OnlineOptionsState $state,
    ): bool {
        switch ($name) {
            case '--no-fix':
                $state->fix = false;
                return true;
            case '--static-only':
                $state->staticOnly = true;
                $state->fix = false;
                return true;
            case '--satori-sync':
                $state->satoriSync = true;
                return true;
            case '--sonnet-explicit-targets':
                $state->sonnetExplicitTargets = true;
                return true;
            case '--satori-cli':
                $state->satoriCli = self::value($name, $inline, $arguments);
                return true;
            case '--satori-profile':
                $state->satoriProfile = self::value($name, $inline, $arguments);
                return true;
            case '--no-progress':
                $state->progress = false;
                return true;
            case '-h':
            case '--help':
                $state->help = true;
                return true;
            default:
                return false;
        }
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

    /** @psalm-pure */
    private static function nonNegativeInteger(string $name, string $value): int
    {
        if (!ctype_digit($value)) {
            throw new InvalidArgumentException($name . ' requires a non-negative integer');
        }

        return (int) $value;
    }
}

/** @internal */
final class OnlineOptionsState
{
    /** @var list<string> */
    public array $repositories = [];
    public ?string $repositoriesFile = null;
    public string $since = '24h';
    public int $discoverySlices = 1;
    public int $limit = 20;
    public ?string $output = null;
    public int $scanTimeout = 300;
    public int $buildTimeout = 600;
    public int $verifyTimeout = 30;
    public int $staticParallel = 2;
    public int $parallelDeterministic = 10;
    public int $parallelSonnet = 2;
    public int $parallelDocker = 12;
    public int $maxCheckouts = 24;
    public int $minFreeDiskGb = 50;
    public string $sonnetModel = 'claude-sonnet-5-5';
    public int $sonnetTimeout = 120;
    public bool $sonnetExplicitTargets = false;
    public ?int $runMinutes = null;
    public int $runDrainMinutes = 15;
    public bool $staticOnly = false;
    public bool $fix = true;
    public bool $satoriSync = false;
    public string $satoriCli = 'satori-v2';
    public ?string $satoriProfile = null;
    public bool $progress = true;
    public bool $help = false;
}
