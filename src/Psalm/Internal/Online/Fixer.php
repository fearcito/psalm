<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use function array_splice;
use function implode;
use function is_array;
use function is_int;
use function is_string;
use function ltrim;
use function preg_match;
use function preg_split;
use function str_contains;
use function str_replace;
use function strlen;
use function substr;

/**
 * @internal
 * @psalm-immutable
 */
final class Fixer
{
    /**
     * @param array<string, mixed> $finding
     * @return array{operator: string, code: string}|null
     * @psalm-pure
     */
    public function fix(array $finding, string $code): ?array
    {
        $line_number = $finding['line'] ?? null;
        $input = $finding['input'] ?? null;
        if (!is_int($line_number)
            || $line_number < 1
            || !is_array($input)
            || !is_string($input['expression'] ?? null)
        ) {
            return null;
        }

        $lines = preg_split('/(?<=\n)/', $code);
        if (!is_array($lines) || !isset($lines[$line_number - 1])) {
            return null;
        }
        $index = $line_number - 1;
        $line = $lines[$index];
        $expression = $input['expression'];
        $issue_type = $finding['issue_type'] ?? null;
        if (!is_string($issue_type)) {
            return null;
        }

        if ($issue_type === 'TaintedShell') {
            if (!str_contains($line, $expression) || str_contains($line, 'escapeshellarg')) {
                return null;
            }
            $lines[$index] = str_replace($expression, 'escapeshellarg((string) ' . $expression . ')', $line);
            return ['operator' => 'shell-argument-escape-v1', 'code' => implode('', $lines)];
        }

        if ($issue_type === 'TaintedInclude') {
            if (preg_match('/\$(allowedFiles|trustedFiles)\s*=\s*\[/i', $code, $matches) !== 1
                || !isset($matches[1])
            ) {
                return null;
            }
            $indent = self::indent($line);
            $guard = $indent . 'if (!in_array((string) ' . $expression . ', $' . $matches[1]
                . ", true)) { http_response_code(400); exit; }\n";
            array_splice($lines, $index, 0, [$guard]);
            return ['operator' => 'include-existing-allowlist-v1', 'code' => implode('', $lines)];
        }

        if ($issue_type === 'TaintedCallable') {
            if (preg_match('/\$(allowed(?:Callables|Functions|Handlers))\s*=\s*\[/i', $code, $matches) !== 1
                || !isset($matches[1])
            ) {
                return null;
            }
            $indent = self::indent($line);
            $guard = $indent . 'if (!in_array((string) ' . $expression . ', $' . $matches[1]
                . ", true)) { http_response_code(400); exit; }\n";
            array_splice($lines, $index, 0, [$guard]);
            return ['operator' => 'callable-existing-allowlist-v1', 'code' => implode('', $lines)];
        }

        if ($issue_type === 'TaintedSSRF') {
            if (preg_match('/\$(allowedHosts|trustedHosts)\s*=\s*\[/i', $code, $matches) !== 1
                || !isset($matches[1])
            ) {
                return null;
            }
            $suffix = substr((string) ($finding['fingerprint'] ?? 'finding'), 0, 8);
            $host = '$_psalmOnlineHost' . $suffix;
            if (str_contains($code, $host)) {
                return null;
            }
            $indent = self::indent($line);
            $guard = $indent . $host . ' = parse_url((string) ' . $expression . ", PHP_URL_HOST);\n"
                . $indent . 'if (!is_string(' . $host . ') || !in_array(' . $host . ', $' . $matches[1]
                . ", true)) { http_response_code(400); exit; }\n";
            array_splice($lines, $index, 0, [$guard]);
            return ['operator' => 'ssrf-existing-host-allowlist-v1', 'code' => implode('', $lines)];
        }

        return null;
    }

    /** @psalm-pure */
    private static function indent(string $line): string
    {
        $length = strlen($line) - strlen(ltrim($line));
        return substr($line, 0, $length);
    }
}
