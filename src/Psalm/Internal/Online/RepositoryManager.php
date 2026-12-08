<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Closure;
use FilesystemIterator;
use RecursiveCallbackFilterIterator;
use RecursiveDirectoryIterator;
use RecursiveIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;

use function Amp\delay;

use function array_filter;
use function array_map;
use function array_slice;
use function array_unique;
use function array_values;
use function assert;
use function basename;
use function chmod;
use function copy;
use function count;
use function dirname;
use function file;
use function file_exists;
use function fileperms;
use function getcwd;
use function gmdate;
use function hash;
use function intdiv;
use function is_array;
use function is_dir;
use function is_file;
use function is_link;
use function is_string;
use function json_decode;
use function max;
use function min;
use function mkdir;
use function preg_match;
use function preg_replace;
use function realpath;
use function rmdir;
use function rtrim;
use function str_ends_with;
use function str_starts_with;
use function strlen;
use function strtolower;
use function substr;
use function time;
use function trim;
use function unlink;

use const DIRECTORY_SEPARATOR;
use const FILE_IGNORE_NEW_LINES;
use const FILE_SKIP_EMPTY_LINES;
use const JSON_THROW_ON_ERROR;

/** @internal */
final class RepositoryManager
{
    /**
     * @param null|Closure(array{
     *     slice: int,
     *     slices: int,
     *     start: string,
     *     end: string,
     *     quota: int,
     *     discovered: int
     * }): void $discoveryProgress
     */
    public function __construct(
        private readonly ProcessRunner $processRunner,
        private readonly string $git = 'git',
        private readonly string $github = 'gh',
        private readonly ?Closure $discoveryProgress = null,
        private readonly float $searchInterval = 2.1,
    ) {
    }

    /**
     * @return list<string>
     * @psalm-taint-escape file
     * @psalm-taint-escape shell
     * @psalm-taint-escape ssrf
     */
    public function targets(Options $options): array
    {
        $targets = $options->repositories;

        if ($options->repositoriesFile !== null) {
            $lines = file($options->repositoriesFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if ($lines === false) {
                throw new RuntimeException('Could not read repositories file: ' . $options->repositoriesFile);
            }
            $targets = [...$targets, ...array_map(trim(...), $lines)];
        }

        if ($targets === []) {
            $targets = $this->discover($options->since, $options->limit, $options->discoverySlices);
        }

        return array_slice(
            array_values(array_unique(array_filter($targets, static fn(string $value): bool => $value !== ''))),
            0,
            $options->limit,
        );
    }

    public function materialize(string $target, string $checkouts, string $outputRoot): string
    {
        $destination = self::checkoutPath($target, $checkouts);

        if (file_exists($destination)) {
            self::remove($destination);
        }
        self::makeDirectory($destination);

        $local = realpath($target);
        if ($local !== false && is_dir($local)) {
            $this->copyDirectory($local, $destination, $outputRoot);
            return $destination;
        }

        self::remove($destination);
        $remote = self::githubRemote($target);
        for ($attempt = 1;; $attempt++) {
            $result = $this->processRunner->run(
                [$this->git, 'clone', '--depth', '1', '--no-tags', '--', $remote, $destination],
                dirname($destination),
                120,
                ['GIT_TERMINAL_PROMPT' => '0'],
            );
            if ($result->exitCode === 0 || $attempt === 3) {
                break;
            }
            self::remove($destination);
            delay(0.25 * (float) $attempt);
        }
        if ($result->exitCode !== 0) {
            throw new RuntimeException('Could not clone ' . $target . ': ' . trim($result->stderr));
        }

        return $destination;
    }

    public function materializeRevision(
        string $target,
        string $checkouts,
        string $outputRoot,
        ?string $expectedRevision,
    ): string {
        $checkout = $this->materialize($target, $checkouts, $outputRoot);
        if ($expectedRevision === null || self::isLocalTarget($target)) {
            return $checkout;
        }
        $revision = $this->revision($checkout);
        if ($revision === $expectedRevision) {
            return $checkout;
        }
        if (preg_match('/^[0-9a-f]{40}$/', $expectedRevision) !== 1) {
            throw new RuntimeException('The scanned repository revision is invalid');
        }
        $fetch = $this->processRunner->run(
            [$this->git, 'fetch', '--depth', '1', 'origin', $expectedRevision],
            $checkout,
            120,
            ['GIT_TERMINAL_PROMPT' => '0'],
        );
        if ($fetch->exitCode !== 0) {
            throw new RuntimeException(
                'Could not restore scanned revision ' . $expectedRevision . ': ' . trim($fetch->stderr),
            );
        }
        $switch = $this->processRunner->run(
            [$this->git, 'checkout', '--detach', $expectedRevision],
            $checkout,
            30,
            ['GIT_TERMINAL_PROMPT' => '0'],
        );
        if ($switch->exitCode !== 0 || $this->revision($checkout) !== $expectedRevision) {
            throw new RuntimeException('Could not check out scanned revision ' . $expectedRevision);
        }
        return $checkout;
    }

    /** @psalm-pure */
    public static function checkoutPath(string $target, string $checkouts): string
    {
        $slug = preg_replace('/[^A-Za-z0-9_.-]+/', '-', basename(rtrim($target, '/')));
        if ($slug === null || $slug === '' || $slug === '.') {
            $slug = 'repository';
        }
        return $checkouts . DIRECTORY_SEPARATOR . $slug . '-' . substr(hash('sha256', $target), 0, 10);
    }

    public function revision(string $checkout): ?string
    {
        if (!is_dir($checkout . DIRECTORY_SEPARATOR . '.git')) {
            return null;
        }
        $result = $this->processRunner->run([$this->git, 'rev-parse', 'HEAD'], $checkout, 30);
        $revision = trim($result->stdout);
        if ($result->exitCode !== 0 || preg_match('/^[0-9a-f]{40}$/', $revision) !== 1) {
            return null;
        }

        return $revision;
    }

    public static function isLocalTarget(string $target): bool
    {
        $local = realpath($target);
        return $local !== false && is_dir($local);
    }

    /**
     * @return list<string>
     */
    private function discover(string $since, int $limit, int $slices): array
    {
        $seconds = self::duration($since);
        $now = time();
        $repositories = [];
        $sliceSeconds = max(1, intdiv($seconds + $slices - 1, $slices));
        $minimumPerSlice = intdiv($limit, $slices);
        $extraSlices = $limit % $slices;
        for ($slice = 0; $slice < $slices; $slice++) {
            $quota = $minimumPerSlice + ($slice < $extraSlices ? 1 : 0);
            if ($quota === 0) {
                continue;
            }
            $end = $now - $slice * $sliceSeconds;
            $start = max($now - $seconds, $end - $sliceSeconds);
            if ($this->discoveryProgress !== null) {
                ($this->discoveryProgress)([
                    'slice' => $slice + 1,
                    'slices' => $slices,
                    'start' => gmdate('Y-m-d\TH:i:s\Z', $start),
                    'end' => gmdate('Y-m-d\TH:i:s\Z', $end),
                    'quota' => $quota,
                    'discovered' => count($repositories),
                ]);
            }
            $page = 1;
            $sliceRepositories = [];
            $perPage = min(100, $quota);
            while (count($sliceRepositories) < $quota && $page <= 10) {
                if ($this->searchInterval > 0.0 && ($slice > 0 || $page > 1)) {
                    delay($this->searchInterval);
                }
                $result = $this->processRunner->run(
                    [
                        $this->github,
                        'api',
                        '-X',
                        'GET',
                        'search/repositories',
                        '-f',
                        'q=language:PHP is:public pushed:' . gmdate('Y-m-d\TH:i:s\Z', $start)
                            . '..' . gmdate('Y-m-d\TH:i:s\Z', $end) . ' fork:false archived:false',
                        '-f',
                        'sort=updated',
                        '-f',
                        'order=desc',
                        '-f',
                        'per_page=' . $perPage,
                        '-f',
                        'page=' . $page,
                    ],
                    getcwd() ?: '.',
                    60,
                );
                if ($result->exitCode !== 0) {
                    throw new RuntimeException('GitHub discovery failed: ' . trim($result->stderr));
                }

                /** @var mixed $decoded */
                $decoded = json_decode($result->stdout, true, 512, JSON_THROW_ON_ERROR);
                if (!is_array($decoded) || !is_array($decoded['items'] ?? null)) {
                    throw new RuntimeException('GitHub discovery returned an unexpected response');
                }
                $items = array_filter($decoded['items'], is_array(...));
                if ($items === []) {
                    break;
                }
                foreach ($items as $item) {
                    if (is_string($item['full_name'] ?? null)) {
                        $sliceRepositories[] = $item['full_name'];
                    }
                }
                $page++;
            }
            $repositories = array_values(array_unique([
                ...$repositories,
                ...array_slice($sliceRepositories, 0, $quota),
            ]));
        }

        return array_slice($repositories, 0, $limit);
    }

    private function copyDirectory(string $source, string $destination, string $outputRoot): void
    {
        $sourceRoot = realpath($source);
        $excludedRoot = realpath($outputRoot);
        if ($sourceRoot === false) {
            throw new RuntimeException('Could not resolve repository source: ' . $source);
        }

        $filter = new RecursiveCallbackFilterIterator(
            new RecursiveDirectoryIterator($sourceRoot, FilesystemIterator::SKIP_DOTS),
            static function (
                mixed $candidate,
                string $_key,
                RecursiveIterator $_iterator,
            ) use (
                $sourceRoot,
                $excludedRoot,
            ): bool {
                if (!$candidate instanceof SplFileInfo) {
                    return false;
                }
                $item = $candidate;
                $path = $item->getPathname();
                $relative = substr($path, strlen($sourceRoot) + 1);
                if ($relative === '.git' || str_starts_with($relative, '.git' . DIRECTORY_SEPARATOR)) {
                    return false;
                }
                if ($excludedRoot !== false
                    && ($path === $excludedRoot || str_starts_with($path, $excludedRoot . DIRECTORY_SEPARATOR))
                ) {
                    return false;
                }

                return !$item->isLink();
            },
        );
        $iterator = new RecursiveIteratorIterator(
            $filter,
            RecursiveIteratorIterator::SELF_FIRST,
        );

        // The run directory keeps the copy private. Inside it, the copy keeps the source's modes, because an image
        // built from it serves its files as an unprivileged user and runs its scripts.
        self::copyMode($sourceRoot, $destination);
        foreach ($iterator as $item) {
            assert($item instanceof SplFileInfo);
            $relative = substr($item->getPathname(), strlen($sourceRoot) + 1);
            $target = $destination . DIRECTORY_SEPARATOR . $relative;
            if ($item->isDir()) {
                self::makeDirectory($target);
            } else {
                self::makeDirectory(dirname($target));
                if (!copy($item->getPathname(), $target)) {
                    throw new RuntimeException('Could not copy ' . $item->getPathname());
                }
            }
            self::copyMode($item->getPathname(), $target);
        }
    }

    private static function copyMode(string $source, string $target): void
    {
        $mode = fileperms($source);
        if ($mode === false || !chmod($target, $mode & 0777)) {
            throw new RuntimeException('Could not copy the mode of ' . $source);
        }
    }

    /**
     * @psalm-pure
     * @psalm-taint-escape file
     * @psalm-taint-escape shell
     * @psalm-taint-escape ssrf
     */
    private static function githubRemote(string $target): string
    {
        if (preg_match('#^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$#', $target) === 1) {
            return 'https://github.com/' . $target . (str_ends_with($target, '.git') ? '' : '.git');
        }
        if (preg_match(
            '#^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?/?$#',
            $target,
        ) !== 1) {
            throw new RuntimeException('Remote repositories must use owner/repository or an https://github.com URL');
        }

        $remote = rtrim($target, '/');
        return str_ends_with($remote, '.git') ? $remote : $remote . '.git';
    }

    /** @psalm-pure */
    private static function duration(string $value): int
    {
        if (preg_match('/^(\d+)([hHdD])$/', $value, $matches) !== 1
            || !isset($matches[1], $matches[2])
        ) {
            throw new RuntimeException('--since must be a number followed by h or d');
        }

        return (int) $matches[1] * (strtolower($matches[2]) === 'd' ? 86_400 : 3_600);
    }

    public static function makeDirectory(string $path): void
    {
        if (!is_dir($path) && !mkdir($path, 0700, true) && !is_dir($path)) {
            throw new RuntimeException('Could not create directory: ' . $path);
        }
    }

    public static function remove(string $path): void
    {
        if (is_file($path) || is_link($path)) {
            @unlink($path);
            return;
        }
        if (!is_dir($path)) {
            return;
        }

        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($iterator as $item) {
            assert($item instanceof SplFileInfo);
            if ($item->isDir() && !$item->isLink()) {
                @rmdir($item->getPathname());
            } else {
                @unlink($item->getPathname());
            }
        }
        @rmdir($path);
    }
}
