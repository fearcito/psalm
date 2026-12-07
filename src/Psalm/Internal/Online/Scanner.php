<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Generator;
use JsonException;
use RuntimeException;

use function array_filter;
use function array_keys;
use function array_slice;
use function array_unique;
use function array_values;
use function bin2hex;
use function count;
use function ctype_space;
use function fclose;
use function feof;
use function file_exists;
use function file_get_contents;
use function file_put_contents;
use function fopen;
use function fread;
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
use function preg_split;
use function random_bytes;
use function realpath;
use function rename;
use function sort;
use function str_contains;
use function str_pad;
use function str_replace;
use function str_starts_with;
use function strlen;
use function substr;
use function trim;
use function unlink;

use const JSON_THROW_ON_ERROR;
use const PHP_BINARY;
use const PREG_SET_ORDER;
use const STR_PAD_LEFT;

/** @internal */
final class Scanner
{
    private const MAX_FLOW_MARKS = 16;

    private const FAMILIES = [
        'TaintedShell' => 'os-command-execution',
        'TaintedCallable' => 'code-execution',
        'TaintedEval' => 'php-code-injection',
        'TaintedInclude' => 'local-file-inclusion',
        'TaintedSSRF' => 'server-side-request-forgery',
        'TaintedFile' => 'path-traversal',
        'TaintedSql' => 'sql-injection',
        'TaintedNosql' => 'nosql-injection',
        'TaintedHtml' => 'cross-site-scripting',
        'TaintedHtmlAttribute' => 'cross-site-scripting',
        'TaintedUrlScheme' => 'cross-site-scripting',
        'TaintedUnserialize' => 'unsafe-deserialization',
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
        $report = $root . '/.psalm-online-report-' . bin2hex(random_bytes(8)) . '.json';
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
                    '--threads=1',
                    '--security-analysis',
                    '--output-format=count',
                    '--report=' . $report,
                    '--report-issues=' . implode(',', array_keys(self::FAMILIES)),
                ],
                $root,
                $this->timeout,
            );
            if ($result->exitCode !== 0 && $result->exitCode !== 2) {
                throw new RuntimeException('Psalm scan failed: ' . trim($result->stderr . "\n" . $result->stdout));
            }
            if (!file_exists($report)) {
                throw new RuntimeException('Psalm did not write its JSON report');
            }
            $findings = self::findingsFromReport($root, $report);
        } finally {
            $reportRemoved = !file_exists($report) || unlink($report);
            if ($autoloadHidden && !rename($hiddenAutoload, $autoload)) {
                throw new RuntimeException('Could not restore the project Composer autoloader after the scan');
            }
            if ($composerHidden && !rename($hiddenComposer, $composer)) {
                throw new RuntimeException('Could not restore composer.json after the isolated scan');
            }
            if (!$reportRemoved) {
                throw new RuntimeException('Could not remove the temporary Psalm online report');
            }
        }

        return $findings;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private static function findingsFromReport(string $root, string $report): array
    {
        $findings = [];
        $seen = [];
        foreach (self::reportItems($report) as $issue) {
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
            $input['sink_api'] = self::sinkName($issue);
            $input['required_url_suffix'] = self::requiredUrlSuffix($root, $input['endpoint_file']);
            $input = [...$input, ...self::requestShape($root, $input)];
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
     * Decode Psalm's top-level report array one issue at a time. Taint traces can make a report tens of megabytes;
     * retaining the encoded report and its decoded copy makes the long-running coordinator exceed PHP's memory limit.
     *
     * @return Generator<int, array<array-key, mixed>>
     */
    private static function reportItems(string $report): Generator
    {
        $handle = fopen($report, 'rb');
        if ($handle === false) {
            throw new RuntimeException('Could not open Psalm JSON report');
        }
        $arrayStarted = false;
        $arrayFinished = false;
        $item = '';
        $depth = 0;
        $inString = false;
        $escaped = false;
        try {
            while (!feof($handle)) {
                $chunk = fread($handle, 65_536);
                if ($chunk === false) {
                    throw new RuntimeException('Could not read Psalm JSON report');
                }
                $length = strlen($chunk);
                for ($offset = 0; $offset < $length; $offset++) {
                    $character = $chunk[$offset];
                    if (!$arrayStarted) {
                        if (ctype_space($character)) {
                            continue;
                        }
                        if ($character !== '[') {
                            throw new RuntimeException('Psalm returned an unexpected JSON report');
                        }
                        $arrayStarted = true;
                        continue;
                    }
                    if ($arrayFinished) {
                        if (!ctype_space($character)) {
                            throw new RuntimeException('Psalm returned trailing JSON report data');
                        }
                        continue;
                    }
                    if ($item === '') {
                        if (ctype_space($character) || $character === ',') {
                            continue;
                        }
                        if ($character === ']') {
                            $arrayFinished = true;
                            continue;
                        }
                        if ($character !== '{') {
                            throw new RuntimeException('Psalm returned a non-object JSON report item');
                        }
                        $item = '{';
                        $depth = 1;
                        continue;
                    }

                    $item .= $character;
                    if ($inString) {
                        if ($escaped) {
                            $escaped = false;
                        } elseif ($character === '\\') {
                            $escaped = true;
                        } elseif ($character === '"') {
                            $inString = false;
                        }
                        continue;
                    }
                    if ($character === '"') {
                        $inString = true;
                    } elseif ($character === '{' || $character === '[') {
                        $depth++;
                    } elseif ($character === '}' || $character === ']') {
                        $depth--;
                    }
                    if ($depth !== 0) {
                        continue;
                    }
                    try {
                        /** @var mixed $decoded */
                        $decoded = json_decode($item, true, 512, JSON_THROW_ON_ERROR);
                    } catch (JsonException $e) {
                        throw new RuntimeException('Psalm wrote an invalid JSON report item', 0, $e);
                    }
                    if (!is_array($decoded)) {
                        throw new RuntimeException('Psalm returned a non-object JSON report item');
                    }
                    yield $decoded;
                    $item = '';
                }
            }
        } finally {
            fclose($handle);
        }
        if (!$arrayStarted || !$arrayFinished || $item !== '') {
            throw new RuntimeException('Psalm wrote a truncated JSON report');
        }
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
        /** @var array<string, array<int, string>> $points */
        $points = [];
        $number = 1;
        if ($sourceLine !== null) {
            $points[$endpoint][$sourceLine] = '[' . $number . '] entry/source: '
                . (is_string($input['superglobal'] ?? null) ? $input['superglobal'] : 'HTTP')
                . ' ' . (is_string($input['key'] ?? null) ? $input['key'] : 'input');
            $number++;
        }
        foreach (self::intermediateFlowPoints($root, $endpoint, $sourceLine, $sinkFile, $sinkLine, $issue) as $point) {
            if ($number >= self::MAX_FLOW_MARKS) {
                break;
            }
            $points[$point['file']][$point['line']] = '[' . $number . '] ' . $point['note'];
            $number++;
        }
        $source = is_string($input['expression'] ?? null) ? $input['expression'] : 'request input';
        $sinkNote = '[' . $number . '] VULNERABLE: ' . $source . ' reaches ' . self::sinkName($issue);
        $points[$sinkFile][$sinkLine] = isset($points[$sinkFile][$sinkLine])
            ? $points[$sinkFile][$sinkLine] . '; ' . $sinkNote
            : $sinkNote;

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
                    $annotation = isset($markers[$number]) ? '  // ' . $markers[$number] : '';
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

    /**
     * Keep only reviewable in-repository trace steps and collapse Psalm's several labels for the
     * same expression into one numbered source line, like JSSpector's annotated flow.
     *
     * @param array<array-key, mixed> $issue
     * @return list<array{file: string, line: int, note: string}>
     */
    private static function intermediateFlowPoints(
        string $root,
        string $sourceFile,
        ?int $sourceLine,
        string $sinkFile,
        int $sinkLine,
        array $issue,
    ): array {
        $trace = is_array($issue['taint_trace'] ?? null) ? array_filter($issue['taint_trace'], is_array(...)) : [];
        $points = [];
        $seen = [];
        foreach ($trace as $node) {
            if (!is_int($node['line_from'] ?? null) || !is_string($node['file_path'] ?? null)) {
                continue;
            }
            $file = self::relativePath($root, $node['file_path']);
            $absolute = realpath($root . '/' . $file);
            $realRoot = realpath($root);
            if ($absolute === false || $realRoot === false || !str_starts_with($absolute, $realRoot . '/')) {
                continue;
            }
            $line = $node['line_from'];
            if (($file === $sourceFile && $line === $sourceLine) || ($file === $sinkFile && $line === $sinkLine)) {
                continue;
            }
            $identity = $file . ':' . $line;
            if (isset($seen[$identity])) {
                continue;
            }
            $seen[$identity] = true;
            $label = is_string($node['label'] ?? null) ? trim(str_replace('`', '', $node['label'])) : '';
            $note = self::flowNote($label, is_string($node['snippet'] ?? null) ? $node['snippet'] : '');
            if ($note === null) {
                continue;
            }
            $points[] = ['file' => $file, 'line' => $line, 'note' => $note];
        }

        return $points;
    }

    /** @psalm-pure */
    private static function flowNote(string $label, string $snippet): ?string
    {
        if ($label === '' || str_starts_with($label, '$_')) {
            return null;
        }
        if ($label === 'concat' || $label === 'string-cast') {
            return 'propagated through string interpolation/concatenation';
        }
        if (str_starts_with($label, 'call to ')) {
            return 'passed to ' . substr($label, strlen('call to '));
        }
        if (str_starts_with($label, '$')) {
            return 'assigned to ' . $label;
        }
        if (str_contains($snippet, 'trim(')) {
            return 'passed through trim() (not a security sanitizer)';
        }
        if (strlen($label) > 80) {
            return substr($label, 0, 79) . '…';
        }

        return 'flow: ' . $label;
    }

    /**
     * @param array<array-key, mixed> $issue
     * @psalm-pure
     */
    private static function sinkName(array $issue): string
    {
        $snippet = is_string($issue['snippet'] ?? null) ? $issue['snippet'] : '';
        $pattern = match ($issue['type'] ?? null) {
            'TaintedShell' => '/\b(exec|system|shell_exec|passthru|popen|proc_open)\s*\(/i',
            'TaintedCallable' => '/\b(call_user_func(?:_array)?)\s*\(/i',
            'TaintedEval' => '/\b(eval|assert|create_function)\s*\(/i',
            'TaintedInclude' => '/\b(include|include_once|require|require_once)\b/i',
            'TaintedSSRF' => '/\b(curl_init|curl_setopt|file_get_contents|fsockopen|stream_socket_client)\s*\(/i',
            'TaintedFile' => '/\b(file_get_contents|file_put_contents|fopen|unlink|copy|file|link|mkdir'
                . '|move_uploaded_file|readfile|rename|rmdir|symlink|touch|glob|scandir|opendir'
                . '|highlight_file|show_source)\s*\(/i',
            'TaintedSql' => '/\b(mysqli_query|mysqli_real_query|mysqli_multi_query|pg_exec|pg_query'
                . '|pg_send_query)\s*\(|->\s*(query|querySingle|exec|prepare|real_query|multi_query)\s*\(/i',
            'TaintedUnserialize' => '/\b(unserialize|igbinary_unserialize)\s*\(/i',
            'TaintedHtml', 'TaintedHtmlAttribute', 'TaintedUrlScheme' => '/\b(echo|print)\b/i',
            default => null,
        };
        if ($pattern !== null && preg_match($pattern, $snippet, $matches) === 1) {
            foreach (array_slice($matches, 1) as $match) {
                if ($match !== '') {
                    return $match;
                }
            }
        }

        return is_string($issue['type'] ?? null) ? $issue['type'] : 'security sink';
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

    /**
     * The parameters the endpoint checks before its logic runs (`isset($_POST['Submit'])`,
     * `$_GET['action'] == 'run'`), sent with both the attack and the control so that both take the checked branch:
     * the compared literal, or `1`. The request is a POST when the attacked parameter comes from `$_POST`, or from
     * `$_REQUEST` while a check reads `$_POST`; a POST sends checked `$_GET` parameters in the query string.
     *
     * @param array{superglobal: 'GET'|'POST'|'REQUEST', key: string, endpoint_file: string, ...} $input
     * @return array{
     *     method: 'GET'|'POST',
     *     companion_parameters: array<string, string>,
     *     query_parameters: array<string, string>
     * }
     */
    private static function requestShape(string $root, array $input): array
    {
        /** @var array{GET: array<string, string>, POST: array<string, string>, REQUEST: array<string, string>} */
        $checked = ['GET' => [], 'POST' => [], 'REQUEST' => []];
        $rootPath = realpath($root);
        $file = realpath($root . '/' . $input['endpoint_file']);
        $code = $rootPath !== false && $file !== false && str_starts_with($file, $rootPath . '/')
            ? file_get_contents($file)
            : false;
        if (is_string($code)) {
            $parameter = '\\$_(GET|POST|REQUEST)\\s*\\[\\s*([\'"])([^\'"]+)\\2\\s*\\]';
            preg_match_all(
                '/' . $parameter . '\\s*===?\\s*([\'"])([^\'"]*)\\4/',
                $code,
                $comparisons,
                PREG_SET_ORDER,
            );
            foreach ($comparisons as $comparison) {
                if (isset($comparison[1], $comparison[3], $comparison[5])) {
                    $checked[self::superglobal($comparison[1])][$comparison[3]] = $comparison[5];
                }
            }
            preg_match_all('/\\b(?:isset|empty)\\s*\\(([^()]*)\\)/i', $code, $calls);
            foreach ($calls[1] ?? [] as $arguments) {
                preg_match_all('/' . $parameter . '/', $arguments, $references, PREG_SET_ORDER);
                foreach ($references as $reference) {
                    if (isset($reference[1], $reference[3])) {
                        $checked[self::superglobal($reference[1])][$reference[3]] ??= '1';
                    }
                }
            }
        }
        foreach (array_keys($checked) as $superglobal) {
            unset($checked[$superglobal][$input['key']]);
        }

        $method = $input['superglobal'] === 'POST' || ($input['superglobal'] === 'REQUEST' && $checked['POST'] !== [])
            ? 'POST'
            : 'GET';

        return [
            'method' => $method,
            'companion_parameters' => [...$checked[$method], ...$checked['REQUEST']],
            'query_parameters' => $method === 'POST' ? $checked['GET'] : [],
        ];
    }

    /**
     * @return 'GET'|'POST'|'REQUEST'
     * @psalm-pure
     */
    private static function superglobal(string $name): string
    {
        return match ($name) {
            'GET' => 'GET',
            'POST' => 'POST',
            default => 'REQUEST',
        };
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
            'php-code-injection' => 'PHP code injection from request input',
            'local-file-inclusion' => 'Local file inclusion from request input',
            'server-side-request-forgery' => 'Server-side request forgery from request input',
            'path-traversal' => 'Arbitrary filesystem access from request input',
            'sql-injection' => 'SQL injection from request input',
            'nosql-injection' => 'NoSQL query injection from request input',
            'cross-site-scripting' => 'Cross-site scripting from request input',
            'unsafe-deserialization' => 'PHP object injection from unsafe deserialization',
        };
    }
}
