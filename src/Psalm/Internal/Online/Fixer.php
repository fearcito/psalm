<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use function array_slice;
use function array_splice;
use function array_unique;
use function count;
use function implode;
use function in_array;
use function is_array;
use function is_int;
use function is_string;
use function ltrim;
use function preg_match;
use function preg_match_all;
use function preg_quote;
use function preg_replace;
use function preg_split;
use function str_contains;
use function str_ends_with;
use function str_replace;
use function str_starts_with;
use function strlen;
use function substr;
use function token_get_all;
use function trim;

use const T_COMMENT;
use const T_CURLY_OPEN;
use const T_DOC_COMMENT;
use const T_END_HEREDOC;
use const T_START_HEREDOC;
use const T_VARIABLE;
use const T_WHITESPACE;

/**
 * @internal
 * @psalm-immutable
 */
final class Fixer
{
    /**
     * @param array<string, mixed> $finding
     * @return array{
     *     operator: string,
     *     code: string,
     *     control_callable?: string,
     *     control_url?: string
     * }|null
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
            if (str_contains($line, $expression) && !str_contains($line, 'escapeshellarg')) {
                $lines[$index] = str_replace($expression, 'escapeshellarg((string) ' . $expression . ')', $line);
                return ['operator' => 'shell-argument-escape-v1', 'code' => implode('', $lines)];
            }

            return self::fixTracedShellArgument($finding, $lines, $index, $expression);
        }

        if ($issue_type === 'TaintedHtml') {
            return self::fixHtmlOutput($finding, $lines, $index, $line, $expression);
        }

        if ($issue_type === 'TaintedInclude') {
            $sinkExpression = str_contains($line, $expression)
                ? $expression
                : (self::includeExpression($line) ?? $expression);
            if (preg_match('/\$(allowedFiles|trustedFiles)\s*=\s*\[/i', $code, $matches) !== 1
                || !isset($matches[1])
            ) {
                if (!str_contains($line, $sinkExpression) || str_contains($line, 'basename(')) {
                    return null;
                }
                $lines[$index] = str_replace(
                    $sinkExpression,
                    'basename((string) ' . $sinkExpression . ')',
                    $line,
                );
                return ['operator' => 'include-basename-confinement-v1', 'code' => implode('', $lines)];
            }
            $indent = self::indent($line);
            $guard = $indent . 'if (!in_array((string) ' . $sinkExpression . ', $' . $matches[1]
                . ", true)) { http_response_code(400); exit; }\n";
            array_splice($lines, $index, 0, [$guard]);
            return ['operator' => 'include-existing-allowlist-v1', 'code' => implode('', $lines)];
        }

        if ($issue_type === 'TaintedCallable') {
            if (preg_match('/\$(allowed(?:Callables|Functions|Handlers))\s*=\s*\[/i', $code, $matches) !== 1
                || !isset($matches[1])
            ) {
                if (!str_contains($line, $expression)
                    || preg_match_all(
                        '/^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/m',
                        $code,
                        $declarations,
                    ) < 1
                    || !isset($declarations[1][0])
                ) {
                    return null;
                }
                $allowed = array_unique($declarations[1]);
                $literal = "['" . implode("', '", $allowed) . "']";
                $indent = self::indent($line);
                $guard = $indent . 'if (!in_array((string) ' . $expression . ', ' . $literal
                    . ", true)) { http_response_code(400); exit; }\n";
                array_splice($lines, $index, 0, [$guard]);
                return [
                    'operator' => 'callable-file-declarations-allowlist-v1',
                    'code' => implode('', $lines),
                    'control_callable' => $declarations[1][0],
                ];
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
                if (preg_match(
                    '/(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\\\\)?curl_init\s*\(([^;]+)\)\s*;/',
                    $line,
                    $curl,
                ) !== 1 || !isset($curl[1], $curl[2])) {
                    return null;
                }
                $suffix = substr((string) ($finding['fingerprint'] ?? 'finding'), 0, 8);
                $parts = '$_psalmOnlineParts' . $suffix;
                $host = '$_psalmOnlineHost' . $suffix;
                $ips = '$_psalmOnlineIps' . $suffix;
                $port = '$_psalmOnlinePort' . $suffix;
                $resolve = '$_psalmOnlineResolve' . $suffix;
                $ip = '$_psalmOnlineIp' . $suffix;
                $indent = self::indent($line);
                $url = trim($curl[2]);
                $guard = $indent . $parts . ' = parse_url((string) ' . $url . ");\n"
                    . $indent . $host . ' = is_array(' . $parts . ') ? (' . $parts . "['host'] ?? null) : null;\n"
                    . $indent . 'if (!is_string(' . $host . ') || !in_array(strtolower((string) (' . $parts
                    . "['scheme'] ?? '')), ['http', 'https'], true)) { http_response_code(400); exit; }\n"
                    . $indent . $ips . ' = filter_var(' . $host . ', FILTER_VALIDATE_IP) !== false ? [' . $host
                    . '] : gethostbynamel(' . $host . ");\n"
                    . $indent . 'if (!is_array(' . $ips . ') || ' . $ips
                    . " === []) { http_response_code(400); exit; }\n"
                    . $indent . 'foreach (' . $ips . ' as ' . $ip . ') { if (filter_var(' . $ip
                    . ', FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) '
                    . "{ http_response_code(400); exit; } }\n"
                    . $indent . $port . ' = (int) (' . $parts . "['port'] ?? (strtolower((string) " . $parts
                    . "['scheme']) === 'https' ? 443 : 80));\n"
                    . $indent . $resolve . " = [];\n"
                    . $indent . 'foreach (' . $ips . ' as ' . $ip . ') { ' . $resolve . '[] = ' . $host . " . ':' . "
                    . $port . " . ':' . (strpos(" . $ip . ", ':') !== false ? '[' . " . $ip . " . ']' : "
                    . $ip . "); }\n";
                $pin = $indent . '\\curl_setopt(' . $curl[1] . ', CURLOPT_RESOLVE, ' . $resolve . ");\n";
                array_splice($lines, $index, 0, [$guard]);
                array_splice($lines, $index + 2, 0, [$pin]);
                $fixed = implode('', $lines);
                $fixed = preg_replace(
                    '/(curl_setopt\s*\(\s*' . preg_quote($curl[1], '/')
                    . '\s*,\s*CURLOPT_FOLLOWLOCATION\s*,\s*)true(\s*\))/i',
                    '$1false$2',
                    $fixed,
                );
                if (!is_string($fixed)) {
                    return null;
                }
                return [
                    'operator' => 'ssrf-public-address-pinning-v1',
                    'code' => $fixed,
                    'control_url' => 'https://example.com/psalm-online-control',
                ];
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

    /**
     * @param array<string, mixed> $finding
     * @param list<string> $lines
     * @return array{operator: string, code: string}|null
     * @psalm-pure
     */
    private static function fixHtmlOutput(
        array $finding,
        array $lines,
        int $index,
        string $line,
        string $sourceExpression,
    ): ?array {
        if (str_contains($line, 'htmlspecialchars(')) {
            return null;
        }
        $sinkExpression = self::htmlSinkExpression($finding, $line, $sourceExpression);
        if ($sinkExpression === null) {
            return null;
        }
        $indent = self::indent($line);
        $newline = str_ends_with($line, "\r\n") ? "\r\n" : "\n";
        if (preg_match('/^\s*(?:\\\\)?var_dump\s*\(/i', $line) === 1) {
            $statement = str_ends_with($line, "\n") ? $line : $line . $newline;
            array_splice($lines, $index, 1, [
                $indent . 'ob_start();' . $newline,
                $statement,
                $indent . "echo htmlspecialchars((string) ob_get_clean(), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');"
                    . $newline,
            ]);
            return ['operator' => 'html-debug-output-escape-v1', 'code' => implode('', $lines)];
        }
        if (preg_match('/\b(?:echo|print)\b|<\?=/i', $line) !== 1) {
            return null;
        }
        $escaped = "htmlspecialchars((string) (" . $sinkExpression
            . "), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')";
        $fixedLine = self::escapeHtmlExpression($line, $sinkExpression, $escaped);
        if ($fixedLine === null) {
            return null;
        }
        $lines[$index] = $fixedLine;
        return ['operator' => 'html-output-escape-v1', 'code' => implode('', $lines)];
    }

    /**
     * @param array<string, mixed> $finding
     * @psalm-pure
     */
    private static function htmlSinkExpression(
        array $finding,
        string $line,
        string $sourceExpression,
    ): ?string {
        $selected = is_array($finding['static'] ?? null)
            && is_string($finding['static']['selected_text'] ?? null)
            ? trim($finding['static']['selected_text'])
            : null;
        if ($selected !== null && str_starts_with($selected, '<?=')) {
            $shortEcho = trim(substr($selected, 3));
            if (str_ends_with($shortEcho, '?>')) {
                $shortEcho = trim(substr($shortEcho, 0, -2));
            }
            if (str_ends_with($shortEcho, ';')) {
                $shortEcho = trim(substr($shortEcho, 0, -1));
            }
            if ($shortEcho !== '' && str_contains($line, $shortEcho)) {
                return $shortEcho;
            }
        }
        if (str_contains($line, $sourceExpression)) {
            return $sourceExpression;
        }
        $trace = $finding['trace'] ?? null;
        if (!is_array($trace)) {
            return $selected !== null
                && preg_match('/^(?:echo|print)\b/i', $selected) !== 1
                && str_contains($line, $selected)
                ? $selected
                : null;
        }
        for ($traceIndex = count($trace) - 1; $traceIndex >= 0; $traceIndex--) {
            $node = $trace[$traceIndex] ?? null;
            if (!is_array($node)
                || !is_string($node['label'] ?? null)
                || !str_starts_with($node['label'], '$')
                || !str_contains($line, $node['label'])
            ) {
                continue;
            }
            return $node['label'];
        }
        if ($selected !== null
            && preg_match('/^(?:echo|print)\b/i', $selected) !== 1
            && str_contains($line, $selected)
        ) {
            return $selected;
        }
        return null;
    }

    /** @psalm-pure */
    private static function escapeHtmlExpression(string $line, string $expression, string $escaped): ?string
    {
        if (preg_match('/^\$[A-Za-z_][A-Za-z0-9_]*$/', $expression) !== 1) {
            if (!str_contains($line, $expression)) {
                return null;
            }
            return str_replace($expression, $escaped, $line);
        }

        $tokens = array_slice(token_get_all('<?php ' . $line), 1);
        $result = '';
        $inString = false;
        $inHeredoc = false;
        $replaced = false;
        $count = count($tokens);
        for ($index = 0; $index < $count; $index++) {
            $token = $tokens[$index];
            $text = is_array($token) ? $token[1] : $token;
            $id = is_array($token) ? $token[0] : null;
            if ($text === '"' && !$inHeredoc) {
                $inString = !$inString;
            } elseif ($id === T_START_HEREDOC || $id === T_END_HEREDOC) {
                $inHeredoc = !$inHeredoc;
            }
            if ($inString
                && $id === T_CURLY_OPEN
                && self::text($tokens, $index + 1) === $expression
                && self::text($tokens, $index + 2) === '}'
            ) {
                $result .= '" . ' . $escaped . ' . "';
                $replaced = true;
                $index += 2;
                continue;
            }
            if ($id === T_VARIABLE && $text === $expression) {
                if ($inHeredoc) {
                    return null;
                }
                $result .= $inString ? '" . ' . $escaped . ' . "' : $escaped;
                $replaced = true;
                continue;
            }
            $result .= $text;
        }

        return $replaced ? $result : null;
    }

    /** @psalm-pure */
    private static function includeExpression(string $line): ?string
    {
        if (preg_match(
            '/\b(?:include|include_once|require|require_once)\s*\(?\s*(\$[A-Za-z_][A-Za-z0-9_]*)/',
            $line,
            $matches,
        ) === 1 && isset($matches[1])) {
            return $matches[1];
        }

        return null;
    }

    /**
     * Escape a request-derived local at the command-construction boundary when Psalm's trace crosses an
     * intermediate command variable before reaching the shell sink.
     *
     * @param array<string, mixed> $finding
     * @param list<string> $lines
     * @return array{operator: string, code: string}|null
     * @psalm-pure
     */
    private static function fixTracedShellArgument(
        array $finding,
        array $lines,
        int $sinkIndex,
        string $expression,
    ): ?array {
        $static = $finding['static'] ?? null;
        $trace = $finding['trace'] ?? null;
        if (!is_array($static)
            || !is_string($static['file_name'] ?? null)
            || !is_array($trace)
        ) {
            return null;
        }

        $sinkFile = $static['file_name'];
        $taintedVariable = null;
        foreach ($trace as $node) {
            if (!is_array($node)
                || ($node['file_name'] ?? null) !== $sinkFile
                || !is_string($node['label'] ?? null)
                || preg_match('/^\$[A-Za-z_][A-Za-z0-9_]*$/', $node['label']) !== 1
                || str_starts_with($node['label'], '$_')
                || !is_string($node['snippet'] ?? null)
                || !str_contains($node['snippet'], $expression)
            ) {
                continue;
            }
            $taintedVariable = $node['label'];
            break;
        }
        if ($taintedVariable === null) {
            return null;
        }

        $escaped = self::escapeConcatenatedVariable($lines[$sinkIndex] ?? '', $taintedVariable);
        if ($escaped !== null) {
            $lines[$sinkIndex] = $escaped;
            return ['operator' => 'shell-sink-argument-escape-v1', 'code' => implode('', $lines)];
        }

        // Lines that build the command from the variable. A line that only reassigns the variable, such as a
        // blacklist filter, keeps it the value the sink receives.
        $reassignment = '/^\s*' . preg_quote($taintedVariable, '/') . '\s*=[^=]/';
        $constructionIndexes = [];
        foreach ($trace as $node) {
            if (!is_array($node)
                || ($node['file_name'] ?? null) !== $sinkFile
                || !is_int($node['line_from'] ?? null)
                || $node['line_from'] < 1
                || $node['line_from'] > $sinkIndex
                || !is_string($node['snippet'] ?? null)
                || !str_contains($node['snippet'], $taintedVariable)
                || str_contains($node['snippet'], $expression)
                || preg_match($reassignment, $node['snippet']) === 1
            ) {
                continue;
            }
            $constructionIndexes[] = $node['line_from'] - 1;
        }
        $constructionIndexes = array_unique($constructionIndexes);
        if ($constructionIndexes === []) {
            return null;
        }

        foreach ($constructionIndexes as $constructionIndex) {
            $escaped = self::escapeConcatenatedVariable($lines[$constructionIndex] ?? '', $taintedVariable);
            if ($escaped === null) {
                return null;
            }
            $lines[$constructionIndex] = $escaped;
        }

        return ['operator' => 'shell-traced-argument-escape-v1', 'code' => implode('', $lines)];
    }

    /**
     * Wrap each use of the variable that is an argument of the sink's command line in escapeshellarg(): concatenated
     * to it, or interpolated as `$variable` or `{$variable}` into a double-quoted string, which is split around it.
     * Returns null for any other use, e.g. the variable as the whole command or in a heredoc: escaping it there
     * would change what the command means.
     *
     * @psalm-pure
     */
    private static function escapeConcatenatedVariable(string $line, string $variable): ?string
    {
        $tokens = array_slice(token_get_all('<?php ' . $line), 1);
        $escapedVariable = 'escapeshellarg((string) ' . $variable . ')';
        $result = '';
        $inString = false;
        $inHeredoc = false;
        $escaped = false;
        $count = count($tokens);
        for ($index = 0; $index < $count; $index++) {
            $token = $tokens[$index];
            $text = is_array($token) ? $token[1] : $token;
            $id = is_array($token) ? $token[0] : null;
            if ($text === '"' && !$inHeredoc) {
                $inString = !$inString;
            } elseif ($id === T_START_HEREDOC || $id === T_END_HEREDOC) {
                $inHeredoc = !$inHeredoc;
            }
            if ($inString
                && $id === T_CURLY_OPEN
                && self::text($tokens, $index + 1) === $variable
                && self::text($tokens, $index + 2) === '}'
            ) {
                if (self::opensShellQuote(self::text($tokens, $index - 1))) {
                    return null;
                }
                $result .= '" . ' . $escapedVariable . ' . "';
                $escaped = true;
                $index += 2;
                continue;
            }
            if ($id === T_VARIABLE && $text === $variable) {
                if ($inHeredoc) {
                    return null;
                }
                if ($inString) {
                    $next = self::text($tokens, $index + 1);
                    if ($next === '[' || $next === '->' || $next === '?->'
                        || self::opensShellQuote(self::text($tokens, $index - 1))
                    ) {
                        return null;
                    }
                    $result .= '" . ' . $escapedVariable . ' . "';
                } elseif (self::neighbour($tokens, $index, -1) === '.' || self::neighbour($tokens, $index, 1) === '.') {
                    if (self::neighbour($tokens, $index, -1) === '.'
                        && self::opensShellQuote(self::neighbour($tokens, $index, -2))
                    ) {
                        return null;
                    }
                    $result .= $escapedVariable;
                } else {
                    return null;
                }
                $escaped = true;
                continue;
            }
            $result .= $text;
        }

        return $escaped ? $result : null;
    }

    /**
     * @param list<string|array{0: int, 1: string, 2: int}> $tokens
     * @psalm-pure
     */
    private static function text(array $tokens, int $index): ?string
    {
        if (!isset($tokens[$index])) {
            return null;
        }

        return is_array($tokens[$index]) ? $tokens[$index][1] : $tokens[$index];
    }

    /**
     * @param list<string|array{0: int, 1: string, 2: int}> $tokens
     * @psalm-pure
     */
    private static function neighbour(array $tokens, int $index, int $offset): ?string
    {
        $step = $offset < 0 ? -1 : 1;
        $remaining = $offset * $step;
        for ($i = $index + $step; isset($tokens[$i]); $i += $step) {
            $token = $tokens[$i];
            if (is_array($token) && in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }
            if (--$remaining === 0) {
                return is_array($token) ? $token[1] : $token;
            }
        }

        return null;
    }

    /**
     * Whether PHP string source that precedes the variable ends inside a shell quote it opened, as in `"ping \""`
     * or `'ping "'`. escapeshellarg() quoting does not apply inside another shell quote.
     *
     * @psalm-pure
     */
    private static function opensShellQuote(?string $literal): bool
    {
        if ($literal === null) {
            return false;
        }
        if (preg_match('/^([\'"])(.*)\1$/s', $literal, $matches) === 1 && isset($matches[2])) {
            $literal = $matches[2];
        }

        return preg_match('/(?:\\\\"|\'|")$/', $literal) === 1;
    }
}
