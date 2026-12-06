<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use JsonException;
use RuntimeException;

use function array_filter;
use function hash;
use function is_array;
use function is_int;
use function is_string;
use function json_decode;
use function preg_match;
use function realpath;
use function str_replace;
use function str_starts_with;
use function strlen;
use function substr;
use function trim;

use const JSON_THROW_ON_ERROR;
use const PHP_BINARY;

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
        $result = $this->processRunner->run(
            [
                PHP_BINARY,
                $this->psalm,
                '--root=' . $root,
                '--no-cache',
                '--no-progress',
                '--no-suggestions',
                '--security-analysis',
                '--output-format=json',
            ],
            $root,
            $this->timeout,
        );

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
        $issues = array_filter($decoded, is_array(...));
        foreach ($issues as $issue) {
            if (!is_string($issue['type'] ?? null)) {
                continue;
            }
            $family = self::FAMILIES[$issue['type']] ?? null;
            if ($family === null) {
                continue;
            }

            $input = self::input($issue);
            if ($input === null) {
                continue;
            }
            $file = self::relativePath($root, (string) ($issue['file_path'] ?? $issue['file_name'] ?? ''));
            $line = is_int($issue['line_from'] ?? null) ? $issue['line_from'] : 0;
            $fingerprint = hash(
                'sha256',
                $issue['type'] . "\0" . $file . "\0" . $input['superglobal'] . "\0" . $input['key'],
            );

            $findings[] = [
                'fingerprint' => $fingerprint,
                'family' => $family,
                'issue_type' => $issue['type'],
                'cwe_ids' => is_array($issue['cwe_ids'] ?? null) ? $issue['cwe_ids'] : [],
                'severity' => 'high',
                'title' => self::title($family),
                'file' => $file,
                'line' => $line,
                'input' => $input,
                'trace' => is_array($issue['taint_trace'] ?? null) ? $issue['taint_trace'] : [],
                'static' => $issue,
            ];
        }

        return $findings;
    }

    /**
     * @param array<array-key, mixed> $issue
     * @return array{superglobal: 'GET'|'POST'|'REQUEST', key: string, expression: string}|null
     * @psalm-pure
     */
    private static function input(array $issue): ?array
    {
        $texts = [];
        if (is_string($issue['snippet'] ?? null)) {
            $texts[] = $issue['snippet'];
        }
        $trace = is_array($issue['taint_trace'] ?? null) ? array_filter($issue['taint_trace'], is_array(...)) : [];
        foreach ($trace as $node) {
            if (is_string($node['snippet'] ?? null)) {
                $texts[] = $node['snippet'];
            }
        }

        foreach ($texts as $text) {
            if (preg_match('/\$_(GET|POST|REQUEST)\s*\[\s*([\'\"])([^\'\"]+)\2\s*\]/', $text, $matches) === 1
                && isset($matches[0], $matches[1], $matches[3])
            ) {
                /** @var 'GET'|'POST'|'REQUEST' $superglobal */
                $superglobal = $matches[1];
                return [
                    'superglobal' => $superglobal,
                    'key' => $matches[3],
                    'expression' => $matches[0],
                ];
            }
        }

        return null;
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
