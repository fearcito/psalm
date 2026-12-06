<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use JsonException;
use RuntimeException;

use function array_filter;
use function array_keys;
use function array_slice;
use function array_unique;
use function array_values;
use function count;
use function file_exists;
use function file_get_contents;
use function file_put_contents;
use function hash;
use function implode;
use function is_array;
use function is_dir;
use function is_int;
use function is_string;
use function json_decode;
use function max;
use function min;
use function preg_match;
use function preg_match_all;
use function realpath;
use function rename;
use function sort;
use function str_contains;
use function str_replace;
use function str_starts_with;
use function strlen;
use function substr;
use function trim;

use const JSON_THROW_ON_ERROR;
use const PHP_BINARY;
use const STR_PAD_LEFT;

/** @internal */
final class Scanner
{
    private const FAMILIES = [
        'TaintedShell' => 'os-command-execution',
        'TaintedCallable' => 'code-execution',
        'TaintedInclude' => 'local-file-inclusion',
        'TaintedSSRF' => 'server-side-request-forgery',
    ];

    public function __construct(
        private readonly ProcessRunner $processRunner,
        private readonly string $psalm,
        private readonly int $timeout,
    ) {
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function scan(string $root): array
    {
        $config = $root . '/.psalm-online.xml';
        if (file_put_contents($config, self::config($root)) === false) {
            throw new RuntimeException('Could not write the isolated Psalm online configuration');
        }
        $composer = $root . '/composer.json';
        $hiddenComposer = $root . '/.psalm-online-composer.json';
        $autoload = $root . '/vendor/autoload.php';
        $hiddenAutoload = $root . '/vendor/.psalm-online-autoload.php';
        $composerHidden = file_exists($composer);
        $autoloadHidden = file_exists($autoload);
        if ($composerHidden && !rename($composer, $hiddenComposer)) {
            throw new RuntimeException('Could not isolate the Composer project metadata');
        }
        if ($autoloadHidden && !rename($autoload, $hiddenAutoload)) {
            if ($composerHidden) {
                rename($hiddenComposer, $composer);
            }
            throw new RuntimeException('Could not isolate the project Composer autoloader');
        }

        try {
            $result = $this->processRunner->run(
                [
                    PHP_BINARY,
                    $this->psalm,
                    '--root=' . $root,
                    '--config=' . $config,
                    '--no-cache',
                    '--no-progress',
                    '--no-suggestions',
                    '--security-analysis',
                    '--output-format=json',
                ],
                $root,
                $this->timeout,
            );
        } finally {
            if ($autoloadHidden && !rename($hiddenAutoload, $autoload)) {
                throw new RuntimeException('Could not restore the project Composer autoloader after the scan');
            }
            if ($composerHidden && !rename($hiddenComposer, $composer)) {
                throw new RuntimeException('Could not restore composer.json after the isolated scan');
            }
        }

        if ($result->exitCode !== 0 && $result->exitCode !== 2) {
            throw new RuntimeException('Psalm scan failed: ' . trim($result->stderr . "\n" . $result->stdout));
        }

        try {
            /** @var mixed $decoded */
            $decoded = json_decode($result->stdout, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new RuntimeException('Psalm did not return JSON: ' . trim($result->stdout), 0, $e);
        }
        if (!is_array($decoded)) {
            throw new RuntimeException('Psalm returned an unexpected JSON report');
        }

        $findings = [];
        $seen = [];
        $issues = array_filter($decoded, is_array(...));
        foreach ($issues as $issue) {
            if (!is_string($issue['type'] ?? null)) {
                continue;
            }
            $family = self::FAMILIES[$issue['type']] ?? null;
            if ($family === null || self::isFalsePositive($issue)) {
                continue;
            }

            $input = self::input($root, $issue);
            if ($input === null) {
                continue;
            }
            $input['encoding'] = self::inputEncoding($issue);
            $input['required_cookies'] = self::requiredCookies($root, $input['endpoint_file']);
            $input['sink_suffix'] = self::sinkSuffix($issue);
            $input['required_url_suffix'] = self::requiredUrlSuffix($root, $input['endpoint_file']);
            $file = self::relativePath($root, (string) ($issue['file_path'] ?? $issue['file_name'] ?? ''));
            $line = is_int($issue['line_from'] ?? null) ? $issue['line_from'] : 0;
            $fingerprint = hash(
                'sha256',
                $issue['type'] . "\0" . $file . "\0" . $line . "\0" . $input['superglobal'] . "\0" . $input['key'],
            );
            if (isset($seen[$fingerprint])) {
                continue;
            }
            $seen[$fingerprint] = true;
            $directVerification = self::supportsDirectVerification($issue);

            $findings[] = [
                'fingerprint' => $fingerprint,
                'family' => $family,
                'issue_type' => $issue['type'],
                'cwe_ids' => is_array($issue['cwe_ids'] ?? null) ? $issue['cwe_ids'] : [],
                'severity' => 'high',
                'title' => self::title($family),
                'file' => $file,
                'line' => $line,
                'affected' => self::affected($root, $file, $line, $input, $issue),
                'input' => $input,
                'verification_supported' => $directVerification,
                'verification_limit_reason' => $directVerification ? null : 'stored-taint-requires-multi-step-state',
                'trace' => is_array($issue['taint_trace'] ?? null) ? $issue['taint_trace'] : [],
                'static' => $issue,
            ];
        }

        return $findings;
    }

    /**
     * Build the same kind of reviewable source-to-sink excerpt exposed by JSSpector. The excerpt
     * is derived only from files inside the checkout and is bounded so a report cannot accidentally
     * embed an entire source file.
     *
     * @param array<string, mixed> $input
     * @param array<array-key, mixed> $issue
     */
    private static function affected(string $root, string $sinkFile, int $sinkLine, array $input, array $issue): ?string
    {
        $endpoint = is_string($input['endpoint_file'] ?? null) ? $input['endpoint_file'] : $sinkFile;
        $sourceLine = self::sourceLine($root, $endpoint, $issue);
        $points = [$sinkFile => [$sinkLine => 'sink']];
        if ($sourceLine !== null) {
            $points[$endpoint][$sourceLine] = $endpoint === $sinkFile && $sourceLine === $sinkLine
                ? 'source-and-sink'
                : 'source';
        }

        $sections = [];
        foreach ($points as $relative => $markers) {
            $rootPath = realpath($root);
            $path = realpath($root . '/' . $relative);
            if ($rootPath === false || $path === false || !str_starts_with($path, $rootPath . '/')) {
                continue;
            }
            $code = file_get_contents($path);
            if (!is_string($code)) {
                continue;
            }
            $lines = preg_split('/\r?\n/', $code);
            if (!is_array($lines)) {
                continue;
            }
            $superglobal = is_string($input['superglobal'] ?? null) ? $input['superglobal'] : 'HTTP';
            $key = is_string($input['key'] ?? null) ? $input['key'] : 'input';
            $issueType = is_string($issue['type'] ?? null) ? $issue['type'] : 'sink';
            /** @var list<int> $lineNumbers */
            $lineNumbers = array_keys($markers);
            sort($lineNumbers);
            /** @var list<array{int, int}> $windows */
            $windows = [];
            foreach ($lineNumbers as $lineNumber) {
                $first = max(1, $lineNumber - 4);
                $last = min(count($lines), $lineNumber + 8);
                $previous = count($windows) - 1;
                if ($previous >= 0 && $first <= $windows[$previous][1] + 2) {
                    $windows[$previous][1] = max($windows[$previous][1], $last);
                    continue;
                }
                $windows[] = [$first, $last];
            }
            $width = strlen((string) count($lines));
            $rendered = [];
            foreach ($windows as $windowIndex => [$first, $last]) {
                if ($windowIndex > 0) {
                    $rendered[] = '…';
                }
                foreach (array_slice($lines, $first - 1, $last - $first + 1, true) as $index => $source) {
                    $number = $index + 1;
                    $annotation = match ($markers[$number] ?? null) {
                        'source' => '  // [1] entry/source: ' . $superglobal . ' ' . $key,
                        'sink' => '  // [2] VULNERABLE: tainted input reaches ' . $issueType,
                        'source-and-sink' => '  // [1] entry/source; [2] VULNERABLE: tainted input reaches '
                            . $issueType,
                        default => '',
                    };
                    $rendered[] = str_pad((string) $number, $width, ' ', STR_PAD_LEFT)
                        . '  ' . $source . $annotation;
                }
            }
            $sections[] = '- `' . $relative . "`\n\n  ```\n  "
                . implode("\n  ", $rendered)
                . "\n  ```";
        }

        return $sections === [] ? null : implode("\n\n", $sections);
    }

    /** @param array<array-key, mixed> $issue */
    private static function sourceLine(string $root, string $endpoint, array $issue): ?int
    {
        $trace = is_array($issue['taint_trace'] ?? null) ? array_filter($issue['taint_trace'], is_array(...)) : [];
        foreach ($trace as $node) {
            if (!is_int($node['line_from'] ?? null) || !is_string($node['file_path'] ?? null)) {
                continue;
            }
            if (self::relativePath($root, $node['file_path']) !== $endpoint) {
                continue;
            }
            $label = is_string($node['label'] ?? null) ? $node['label'] : '';
            if (str_starts_with($label, '$_')) {
                return $node['line_from'];
            }
        }

        return null;
    }

    private static function config(string $root): string
    {
        $ignored = [];
        foreach (['vendor', 'runs'] as $directory) {
            if (is_dir($root . '/' . $directory)) {
                $ignored[] = '            <directory name="' . $directory . '" />';
            }
        }
        $ignore_files = $ignored === []
            ? ''
            : "\n        <ignoreFiles>\n" . implode("\n", $ignored) . "\n        </ignoreFiles>";

        $config = <<<'XML'
<?xml version="1.0"?>
<psalm
    errorLevel="8"
    findUnusedCode="false"
    findUnusedVariablesAndParams="false"
    resolveFromConfigFile="true"
>
    <projectFiles>
        <directory name="." />
__IGNORE_FILES__
    </projectFiles>
</psalm>
XML
        ;

        return str_replace('__IGNORE_FILES__', $ignore_files, $config);
    }

    /**
     * @param array<array-key, mixed> $issue
     * @return array{
     *     superglobal: 'GET'|'POST'|'REQUEST',
     *     key: string,
     *     expression: string,
     *     endpoint_file: string,
     *     encoding?: 'identity'|'base64-reverse',
     *     required_cookies?: list<string>,
     *     sink_suffix?: string,
     *     required_url_suffix?: string
     * }|null
     */
    private static function input(string $root, array $issue): ?array
    {
        $texts = [];
        if (is_string($issue['snippet'] ?? null)) {
            $texts[] = [
                'snippet' => $issue['snippet'],
                'file' => is_string($issue['file_path'] ?? null) ? $issue['file_path'] : '',
            ];
        }
        $trace = is_array($issue['taint_trace'] ?? null) ? array_filter($issue['taint_trace'], is_array(...)) : [];
        foreach ($trace as $node) {
            if (is_string($node['snippet'] ?? null)) {
                $texts[] = [
                    'snippet' => $node['snippet'],
                    'file' => is_string($node['file_path'] ?? null) ? $node['file_path'] : '',
                ];
            }
        }

        foreach ($texts as $text) {
            if (preg_match(
                '/\$_(GET|POST|REQUEST)\s*\[\s*([\'\"])([^\'\"]+)\2\s*\]/',
                $text['snippet'],
                $matches,
            ) === 1
                && isset($matches[0], $matches[1], $matches[3])
            ) {
                /** @var 'GET'|'POST'|'REQUEST' $superglobal */
                $superglobal = $matches[1];
                return [
                    'superglobal' => $superglobal,
                    'key' => $matches[3],
                    'expression' => $matches[0],
                    'endpoint_file' => self::relativePath($root, $text['file']),
                ];
            }
        }

        return null;
    }

    /**
     * @param array<array-key, mixed> $issue
     * @psalm-pure
     */
    private static function inputEncoding(array $issue): string
    {
        $trace = is_array($issue['taint_trace'] ?? null) ? array_filter($issue['taint_trace'], is_array(...)) : [];
        $hasBase64Decode = false;
        $hasReverse = false;
        foreach ($trace as $node) {
            if (!is_string($node['snippet'] ?? null)) {
                continue;
            }
            $hasBase64Decode = $hasBase64Decode || str_contains($node['snippet'], 'base64_decode');
            $hasReverse = $hasReverse || str_contains($node['snippet'], 'strrev');
        }

        return $hasBase64Decode && $hasReverse ? 'base64-reverse' : 'identity';
    }

    /**
     * @param array<array-key, mixed> $issue
     * @psalm-pure
     */
    private static function sinkSuffix(array $issue): string
    {
        if (($issue['type'] ?? null) === 'TaintedInclude'
            && is_string($issue['snippet'] ?? null)
            && preg_match('/\.\s*([\'\"])(\.[A-Za-z0-9._-]+)\1/', $issue['snippet'], $matches) === 1
            && isset($matches[2])
        ) {
            return $matches[2];
        }

        return '';
    }

    /** @return list<string> */
    private static function requiredCookies(string $root, string $endpoint): array
    {
        $rootPath = realpath($root);
        $file = realpath($root . '/' . $endpoint);
        if ($rootPath === false || $file === false || !str_starts_with($file, $rootPath . '/')) {
            return [];
        }
        $code = file_get_contents($file);
        if (!is_string($code)
            || preg_match_all('/\$_COOKIE\s*\[\s*([\'\"])([A-Za-z0-9_.-]+)\1\s*\]/', $code, $matches) < 1
            || !isset($matches[2])
        ) {
            return [];
        }

        return array_values(array_unique($matches[2]));
    }

    private static function requiredUrlSuffix(string $root, string $endpoint): string
    {
        $rootPath = realpath($root);
        $file = realpath($root . '/' . $endpoint);
        if ($rootPath === false || $file === false || !str_starts_with($file, $rootPath . '/')) {
            return '';
        }
        $code = file_get_contents($file);
        if (!is_string($code)
            || preg_match(
                '/\$(?:(?:suffix|extension|ext)|[A-Za-z_][A-Za-z0-9_]*(?:suffix|extension|ext)[A-Za-z0-9_]*)'
                    . '\s*!={1,2}\s*([\'\"])([A-Za-z0-9]+)\1/i',
                $code,
                $matches,
            ) !== 1
            || !isset($matches[2])
        ) {
            return '';
        }

        return '.' . $matches[2];
    }

    /**
     * A local path assembled below a fixed directory cannot control the URL scheme or host. Psalm intentionally
     * reports the broad file_get_contents sink as SSRF, but psalm online only claims SSRF when a remote target can
     * still be attacker-controlled.
     *
     * @param array<array-key, mixed> $issue
     * @psalm-pure
     */
    private static function isFalsePositive(array $issue): bool
    {
        if (($issue['type'] ?? null) !== 'TaintedSSRF' || !is_string($issue['snippet'] ?? null)) {
            return false;
        }

        if (preg_match(
            '/(?:curl_(?:init|setopt)|CURLOPT_URL|file_get_contents|fsockopen|stream_socket_client'
                . '|->(?:get|post|request|sendRequest))\s*\(/i',
            $issue['snippet'],
        ) !== 1) {
            return true;
        }

        if (!str_contains($issue['snippet'], 'file_get_contents')) {
            return false;
        }

        $trace = is_array($issue['taint_trace'] ?? null) ? array_filter($issue['taint_trace'], is_array(...)) : [];
        foreach ($trace as $node) {
            if (is_string($node['snippet'] ?? null)
                && (str_contains($node['snippet'], 'DIRECTORY_SEPARATOR')
                    || preg_match('/(?:dirname|realpath)\s*\(/', $node['snippet']) === 1)
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * The current deterministic harness sends one request and observes one causal effect. Stored taint needs a
     * separate state-seeding request and is retained as a static candidate without being mislabeled as reproduced.
     *
     * @param array<array-key, mixed> $issue
     * @psalm-pure
     */
    private static function supportsDirectVerification(array $issue): bool
    {
        $trace = is_array($issue['taint_trace'] ?? null) ? array_filter($issue['taint_trace'], is_array(...)) : [];
        foreach ($trace as $node) {
            if (is_string($node['label'] ?? null) && str_starts_with($node['label'], 'database')) {
                return false;
            }
        }

        return true;
    }

    private static function relativePath(string $root, string $file): string
    {
        $realRoot = realpath($root);
        $realFile = realpath($file);
        $root = str_replace('\\', '/', $realRoot === false ? $root : $realRoot);
        $file = str_replace('\\', '/', $realFile === false ? $file : $realFile);
        if (str_starts_with($file, $root . '/')) {
            return substr($file, strlen($root) + 1);
        }

        return $file;
    }

    /** @psalm-pure */
    private static function title(string $family): string
    {
        return match ($family) {
            'os-command-execution' => 'OS command execution from request input',
            'code-execution' => 'Code execution from an attacker-controlled callable or expression',
            'local-file-inclusion' => 'Local file inclusion from request input',
            'server-side-request-forgery' => 'Server-side request forgery from request input',
        };
    }
}
