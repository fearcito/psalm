<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Amp\CancelledException;
use Amp\Socket\ConnectException;
use Amp\TimeoutCancellation;
use RuntimeException;

use function Amp\ByteStream\buffer;
use function Amp\Socket\connect;
use function Amp\delay;
use function abs;
use function array_map;
use function array_splice;
use function base64_encode;
use function basename;
use function bin2hex;
use function clearstatcache;
use function explode;
use function file_exists;
use function file_get_contents;
use function file_put_contents;
use function filesize;
use function hash;
use function http_build_query;
use function implode;
use function is_array;
use function is_int;
use function is_string;
use function json_encode;
use function ltrim;
use function microtime;
use function preg_match;
use function preg_split;
use function random_bytes;
use function rawurlencode;
use function realpath;
use function str_contains;
use function str_ends_with;
use function str_replace;
use function str_starts_with;
use function strlen;
use function strrev;
use function substr;
use function trim;
use function unlink;

use const DIRECTORY_SEPARATOR;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const PHP_QUERY_RFC3986;

/** @internal */
final class Verifier
{
    private const MAX_RAW_RESPONSE_BYTES = 8_000;

    public function __construct(
        private readonly StackLauncher $stackLauncher,
        private readonly int $timeout,
    ) {
    }

    /**
     * @param array<string, mixed> $finding
     * @return array{
     *     exploited: bool,
     *     causal_effect_observed: bool,
     *     attack_sink_reached: bool,
     *     benign_control_passed: bool,
     *     control_sink_reached: bool,
     *     control_effect_observed: bool,
     *     method: 'GET'|'POST',
     *     endpoint: string,
     *     attack_parameters: array<string, string>,
     *     control_parameters: array<string, string>,
     *     attack_response_sha256: string,
     *     control_response_sha256: string,
     *     proof: array{
     *         command: string,
     *         command_redacted: false,
     *         stdout: string,
     *         output_safety: 'oracle-proof'
     *     },
     *     nonce: string,
     *     stack: array<string, scalar|null>
     * }
     */
    public function verify(array $finding, string $root, string $proofDirectory): array
    {
        $input = $finding['input'] ?? null;
        $family = $finding['family'] ?? null;
        $file = $finding['file'] ?? null;
        if (!is_array($input) || !is_string($family) || !is_string($file)) {
            throw new RuntimeException('Finding does not contain a verifiable source, family, and file');
        }
        /** @var array<string, mixed> $input */

        RepositoryManager::makeDirectory($proofDirectory);
        $nonce = bin2hex(random_bytes(12));
        $canary = $proofDirectory . DIRECTORY_SEPARATOR . 'canary-' . $nonce;
        $sinkMarker = $proofDirectory . DIRECTORY_SEPARATOR . 'sink-' . $nonce . '.log';
        $callbackLog = $proofDirectory . DIRECTORY_SEPARATOR . 'callback-' . $nonce . '.log';
        $containerCanary = '/psalm-online-proof/' . basename($canary);
        $containerSinkMarker = '/psalm-online-proof/' . basename($sinkMarker);
        $callableName = 'psalm_online_callable_' . $nonce;
        $instrumentation = self::instrumentSink(
            $finding,
            $root,
            $containerSinkMarker,
            $nonce,
            $callableName,
            $containerCanary,
        );
        $callbackRouter = $proofDirectory . DIRECTORY_SEPARATOR . 'callback-router-' . $nonce . '.php';
        $routerCode = '<?php file_put_contents('
            . self::phpString('/proof/' . basename($callbackLog))
            . ', (string) ($_SERVER["REQUEST_URI"] ?? "") . "\\n", FILE_APPEND); '
            . 'header("Content-Type: text/plain"); echo '
            . self::phpString($nonce)
            . ';';
        if (file_put_contents($callbackRouter, $routerCode) === false) {
            throw new RuntimeException('Could not create the verification controller');
        }
        try {
            $stack = $this->stackLauncher->launch($root, $proofDirectory, $callbackRouter, $finding);
            try {
                $this->awaitServer($stack->port);
                [$attack, $control] = $this->payloads(
                    $family,
                    $input,
                    $nonce,
                    $containerCanary,
                    $proofDirectory,
                    '/psalm-online-proof',
                    'http://psalm-online-callback:8080',
                    'http://localhost:' . (string) ($stack->metadata['container_port'] ?? 80) . '/',
                    $callableName,
                );
                $method = ($input['superglobal'] ?? 'GET') === 'POST' ? 'POST' : 'GET';
                $entrypoint = is_string($input['endpoint_file'] ?? null) && $input['endpoint_file'] !== ''
                    ? $input['endpoint_file']
                    : $file;
                if ($stack->documentRoot !== '' && str_starts_with($entrypoint, $stack->documentRoot . '/')) {
                    $entrypoint = substr($entrypoint, strlen($stack->documentRoot) + 1);
                }
                $path = '/' . self::urlPath($entrypoint);

                self::unlinkIfExists($sinkMarker);
                self::unlinkIfExists($canary);
                self::unlinkIfExists($callbackLog);
                $attackResponse = $this->request($stack->port, $method, $path, $attack, $input);
                $attackSinkReached = $this->awaitFile($sinkMarker);
                $attackMarkerSize = $attackSinkReached ? (int) filesize($sinkMarker) : 0;
                [$effectObserved, $effectDetail] = $this->observeEffect(
                    $family,
                    $canary,
                    $callbackLog,
                    $nonce,
                    $input,
                );

                [$controlResponse, $controlSinkReached, $controlEffectObserved, $controlPassed]
                    = $this->verifyControl(
                    $stack->port,
                    $method,
                    $path,
                    $control,
                    $input,
                    $family,
                    $canary,
                    $callbackLog,
                    $nonce,
                    $sinkMarker,
                    $attackMarkerSize,
                );

                $proofCommand = self::reproductionCommand(
                    $stack->port,
                    $method,
                    $path,
                    $attack,
                    $input,
                    $this->timeout,
                );
                $proofTranscript = self::proofTranscript(
                    $family,
                    $file,
                    $finding['line'] ?? null,
                    $attackResponse,
                    $attackSinkReached,
                    $effectObserved,
                    $controlPassed,
                    $controlEffectObserved,
                    $effectDetail,
                    self::evidencePath($family, $callbackLog, $containerCanary),
                );

                $verification = [
                    'exploited' => $attackSinkReached && $effectObserved && $controlPassed,
                    'causal_effect_observed' => $effectObserved,
                    'attack_sink_reached' => $attackSinkReached,
                    'benign_control_passed' => $controlPassed,
                    'control_sink_reached' => $controlSinkReached,
                    'control_effect_observed' => $controlEffectObserved,
                    'method' => $method,
                    'endpoint' => $path,
                    'attack_parameters' => $attack,
                    'control_parameters' => $control,
                    'attack_response_sha256' => hash('sha256', $attackResponse),
                    'control_response_sha256' => hash('sha256', $controlResponse),
                    'proof' => [
                        'command' => $proofCommand,
                        'command_redacted' => false,
                        'stdout' => $proofTranscript,
                        'output_safety' => 'oracle-proof',
                    ],
                    'nonce' => $nonce,
                    'stack' => $stack->metadata,
                ];
            } finally {
                $stack->stop();
            }
        } finally {
            if (file_put_contents($instrumentation['file'], $instrumentation['code']) === false) {
                throw new RuntimeException('Could not restore the instrumented sink file');
            }
        }

        return $verification;
    }

    /**
     * @param array<string, string> $control
     * @param array<string, mixed> $input
     * @return array{string, bool, bool, bool}
     */
    private function verifyControl(
        int $port,
        string $method,
        string $path,
        array $control,
        array $input,
        string $family,
        string $canary,
        string $callbackLog,
        string $nonce,
        string $sinkMarker,
        int $attackMarkerSize,
    ): array {
        // The attack oracle must not survive into the control branch. Removing it lets the
        // verifier prove that the benign request reaches the same sink without independently
        // producing the attack effect.
        self::unlinkIfExists($canary);
        self::unlinkIfExists($callbackLog);
        $response = $this->request($port, $method, $path, $control, $input);
        $sinkReached = $this->awaitGrowth($sinkMarker, $attackMarkerSize);
        [$effectObserved] = $this->observeEffect($family, $canary, $callbackLog, $nonce, $input);

        return [$response, $sinkReached, $effectObserved, $sinkReached && !$effectObserved];
    }

    /** @psalm-pure */
    private static function evidencePath(string $family, string $callbackLog, string $containerCanary): string
    {
        return $family === 'server-side-request-forgery'
            ? '/proof/' . basename($callbackLog)
            : $containerCanary;
    }

    /**
     * @param array<string, mixed> $input
     * @return array{array<string, string>, array<string, string>}
     */
    private function payloads(
        string $family,
        array $input,
        string $nonce,
        string $canary,
        string $proofDirectory,
        string $containerProofDirectory,
        string $callbackBaseUrl,
        string $stackControlUrl,
        string $callableName,
    ): array {
        $key = is_string($input['key'] ?? null) ? $input['key'] : '';
        $controlCallable = is_string($input['control_callable'] ?? null)
            ? $input['control_callable']
            : 'strlen';
        $controlUrl = is_string($input['control_url'] ?? null)
            ? $input['control_url']
            : $stackControlUrl;
        return match ($family) {
            'os-command-execution' => [
                [$key => self::encodeInput(
                    $input,
                    'hello;id > ' . self::shellQuote($canary) . ';#',
                )],
                [$key => self::encodeInput($input, 'hello')],
            ],
            'code-execution' => [
                [
                    $key => self::encodeInput($input, $callableName),
                    'argument' => 'psalm-online',
                ],
                [$key => self::encodeInput($input, $controlCallable), 'argument' => 'hello'],
            ],
            'local-file-inclusion' => $this->includePayloads(
                $input,
                $key,
                $nonce,
                $canary,
                $proofDirectory,
                $containerProofDirectory,
            ),
            'server-side-request-forgery' => [
                    [$key => self::encodeInput(
                        $input,
                        $callbackBaseUrl . '/' . $nonce . self::urlSuffix($input),
                    )],
                    [$key => self::encodeInput(
                        $input,
                        $controlUrl . self::urlSuffix($input),
                    )],
                ],
            default => throw new RuntimeException('Unsupported verification family: ' . $family),
        };
    }

    /**
     * @param array<string, mixed> $input
     * @return array{array<string, string>, array<string, string>}
     */
    private function includePayloads(
        array $input,
        string $key,
        string $nonce,
        string $canary,
        string $proofDirectory,
        string $containerProofDirectory,
    ): array {
        $payloadName = 'include-' . $nonce . '.php';
        $payload = $proofDirectory . DIRECTORY_SEPARATOR . $payloadName;
        $code = '<?php file_put_contents(' . self::phpString($canary) . ', '
            . self::phpString($nonce) . '); echo ' . self::phpString($nonce) . ';';
        if (file_put_contents($payload, $code) === false) {
            throw new RuntimeException('Could not create the local-file-inclusion payload');
        }

        $suffix = is_string($input['sink_suffix'] ?? null) ? $input['sink_suffix'] : '';
        $containerPayload = $containerProofDirectory . '/' . $payloadName;
        $attack = $suffix !== '' && str_ends_with($containerPayload, $suffix)
            ? substr($containerPayload, 0, -strlen($suffix))
            : $containerPayload;
        $controlFile = 'home.php';
        $control = $suffix !== '' && substr($controlFile, -strlen($suffix)) === $suffix
            ? substr($controlFile, 0, -strlen($suffix))
            : $controlFile;

        return [[$key => self::encodeInput($input, $attack)], [$key => self::encodeInput($input, $control)]];
    }

    /**
     * @param array<string, string> $parameters
     * @param array<string, mixed> $input
     */
    private function request(int $port, string $method, string $path, array $parameters, array $input): string
    {
        $encoded = http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
        $body = $method === 'POST' ? $encoded : '';
        $target = $path . ($method === 'GET' && $encoded !== '' ? '?' . $encoded : '');
        $request = $method . ' ' . $target . " HTTP/1.0\r\n"
            . 'Host: 127.0.0.1:' . $port . "\r\n"
            . "Connection: close\r\n";
        $cookies = is_array($input['required_cookies'] ?? null) ? $input['required_cookies'] : [];
        if ($cookies !== []) {
            $request .= 'Cookie: ' . implode('; ', array_map(
                static fn(mixed $cookie): string => (string) $cookie . '=psalm-online',
                $cookies,
            )) . "\r\n";
        }
        if ($method === 'POST') {
            $request .= "Content-Type: application/x-www-form-urlencoded\r\n"
                . 'Content-Length: ' . strlen($body) . "\r\n";
        }
        $request .= "\r\n" . $body;

        $socket = connect('127.0.0.1:' . $port, cancellation: new TimeoutCancellation($this->timeout));
        $socket->write($request);
        $socket->end();

        return buffer($socket, new TimeoutCancellation($this->timeout), 1_048_576);
    }

    /**
     * Build a copy-pasteable equivalent of the exact HTTP request sent by the verifier.
     * The command contains only verifier-generated payloads and the locally allocated port;
     * application output and credentials are deliberately excluded.
     *
     * @param array<string, string> $parameters
     * @param array<string, mixed> $input
     * @psalm-pure
     */
    private static function reproductionCommand(
        int $port,
        string $method,
        string $path,
        array $parameters,
        array $input,
        int $timeout,
    ): string {
        $url = 'http://${TARGET_HOST}:' . $port . $path;
        $parts = [
            'TARGET_HOST="${TARGET_HOST:-127.0.0.1}";',
            'curl -sS --globoff --max-time ' . $timeout,
            '--request ' . $method,
            '--include',
            '--url "' . $url . '"',
        ];
        $cookies = is_array($input['required_cookies'] ?? null) ? $input['required_cookies'] : [];
        if ($cookies !== []) {
            $parts[] = '--header ' . self::shellQuote('Cookie: ' . implode('; ', array_map(
                static fn(mixed $cookie): string => (string) $cookie . '=psalm-online',
                $cookies,
            )));
        }
        if ($method === 'POST') {
            $parts[] = '--header ' . self::shellQuote('Content-Type: application/x-www-form-urlencoded');
        } else {
            $parts[] = '--get';
        }
        foreach ($parameters as $key => $value) {
            // curl performs the same RFC3986 form encoding as the verifier, but leaving the
            // value readable here makes the injected command/URL/path auditable in the PoC.
            $parts[] = '--data-urlencode ' . self::shellDoubleQuote($key . '=' . $value);
        }

        return implode(" \\\n  ", $parts);
    }

    /**
     * Show the exact bounded HTTP response separately from the raw sandbox oracle.  The labels
     * make it explicit which bytes came from the application and which were read by the verifier
     * from the nonce-bound artifact; neither is rewritten into a synthetic application response.
     *
     * @psalm-pure
     */
    private static function proofTranscript(
        string $family,
        string $file,
        mixed $line,
        string $response,
        bool $sinkReached,
        bool $effectObserved,
        bool $controlPassed,
        bool $controlEffectObserved,
        ?string $effectDetail,
        string $evidencePath,
    ): string {
        $location = $file . (is_int($line) ? ':' . $line : '');
        $rawResponse = strlen($response) > self::MAX_RAW_RESPONSE_BYTES
            ? substr($response, 0, self::MAX_RAW_RESPONSE_BYTES) . "\n[truncated]"
            : $response;
        $lines = [
            '=== Raw sandbox evidence ===',
            '$ cat ' . self::shellQuote($evidencePath),
        ];
        if ($effectObserved && $effectDetail !== null) {
            $lines[] = $effectDetail;
        } else {
            $lines[] = '[artifact absent]';
        }
        $lines[] = '';
        $lines[] = '=== Verification facts ===';
        $lines[] = 'instrumented sink ' . $location . ': ' . ($sinkReached ? 'reached' : 'not reached');
        $lines[] = 'attack artifact: ' . ($effectObserved ? 'observed' : 'absent');
        $lines[] = 'benign control reached same sink: ' . ($controlPassed ? 'yes' : 'no');
        $lines[] = 'benign control produced attack artifact: ' . ($controlEffectObserved ? 'yes' : 'no');
        $lines[] = '';
        $lines[] = '=== Raw HTTP response (bounded to ' . self::MAX_RAW_RESPONSE_BYTES . ' bytes) ===';
        $lines[] = rtrim($rawResponse);

        return implode("\n", $lines);
    }

    /**
     * @param array<string, mixed> $finding
     * @return array{file: string, code: string}
     */
    private static function instrumentSink(
        array $finding,
        string $root,
        string $marker,
        string $nonce,
        string $callableName,
        string $canary,
    ): array {
        $relative = $finding['file'] ?? null;
        $line = $finding['line'] ?? null;
        $issueType = $finding['issue_type'] ?? null;
        if (!is_string($relative) || !is_int($line) || !is_string($issueType)) {
            throw new RuntimeException('Finding does not identify an instrumentable sink');
        }
        $rootPath = realpath($root);
        $file = realpath($root . DIRECTORY_SEPARATOR . $relative);
        if ($rootPath === false || $file === false || !str_starts_with($file, $rootPath . DIRECTORY_SEPARATOR)) {
            throw new RuntimeException('Finding sink escaped the repository checkout');
        }
        $code = file_get_contents($file);
        if (!is_string($code)) {
            throw new RuntimeException('Could not read the finding sink for instrumentation');
        }
        $lines = preg_split('/(?<=\n)/', $code);
        if (!is_array($lines)) {
            throw new RuntimeException('Could not read the finding sink for instrumentation');
        }
        $pattern = match ($issueType) {
            'TaintedShell' => '/\b(?:exec|system|shell_exec|passthru|popen|proc_open)\s*\(/i',
            'TaintedCallable' => '/(?:call_user_func(?:_array)?\s*\(|new\s+\$|->\s*\$[A-Za-z_])/i',
            'TaintedInclude' => '/\b(?:include|include_once|require|require_once)\b/i',
            'TaintedSSRF' => '/(?:curl_(?:init|setopt)|file_get_contents|fsockopen|stream_socket_client'
                . '|->(?:get|post|request|sendRequest))\s*\(/i',
            default => throw new RuntimeException('Unsupported sink instrumentation type: ' . $issueType),
        };
        $preferred = $line - 1;
        $index = null;
        $distance = null;
        $reportedSnippet = is_array($finding['static'] ?? null)
            && is_string($finding['static']['snippet'] ?? null)
            ? trim($finding['static']['snippet'])
            : '';
        foreach ($lines as $candidateIndex => $candidate) {
            if ($reportedSnippet !== '' && trim($candidate) === $reportedSnippet) {
                $index = $candidateIndex;
                break;
            }
            if (preg_match($pattern, $candidate) !== 1) {
                continue;
            }
            $candidateDistance = abs($candidateIndex - $preferred);
            if ($distance === null || $candidateDistance < $distance) {
                $index = $candidateIndex;
                $distance = $candidateDistance;
            }
        }
        if ($index === null || !isset($lines[$index])) {
            throw new RuntimeException('Could not locate the reported sink for runtime instrumentation');
        }
        $candidate = $lines[$index];
        $indent = substr($candidate, 0, strlen($candidate) - strlen(ltrim($candidate)));
        $statement = $indent . '\\file_put_contents(' . self::phpString($marker) . ', '
            . self::phpString($nonce . "\n") . ', FILE_APPEND);' . "\n";
        if ($issueType === 'TaintedCallable') {
            $statement = $indent . 'if (!\\function_exists(' . self::phpString($callableName) . ')) { function '
                . $callableName . '(...$_psalmOnlineIgnored): void { \\file_put_contents('
                . self::phpString($canary) . ', ' . self::phpString($nonce) . '); } }' . "\n"
                . $statement;
        }
        array_splice($lines, $index, 0, [$statement]);
        if (file_put_contents($file, implode('', $lines)) === false) {
            throw new RuntimeException('Could not instrument the reported sink');
        }

        return ['file' => $file, 'code' => $code];
    }

    private static function unlinkIfExists(string $file): void
    {
        if (file_exists($file)) {
            unlink($file);
        }
    }

    /**
     * @param array<string, mixed> $input
     * @psalm-pure
     */
    private static function encodeInput(array $input, string $value): string
    {
        return ($input['encoding'] ?? 'identity') === 'base64-reverse'
            ? base64_encode(strrev($value))
            : $value;
    }

    /**
     * @param array<string, mixed> $input
     * @psalm-pure
     */
    private static function urlSuffix(array $input): string
    {
        return is_string($input['required_url_suffix'] ?? null) ? $input['required_url_suffix'] : '';
    }

    private function awaitServer(int $port): void
    {
        $deadline = microtime(true) + (float) $this->timeout;
        do {
            try {
                $socket = connect('127.0.0.1:' . $port, cancellation: new TimeoutCancellation(1));
                $socket->close();
                return;
            } catch (ConnectException|CancelledException) {
                delay(0.05);
            }
        } while (microtime(true) < $deadline);

        throw new RuntimeException('PHP verification server did not start on port ' . $port);
    }

    private function awaitFile(string $path): bool
    {
        $deadline = microtime(true) + 1.0;
        do {
            if (file_exists($path)) {
                return true;
            }
            delay(0.025);
        } while (microtime(true) < $deadline);
        return false;
    }

    private function awaitContent(string $path, string $needle): bool
    {
        $deadline = microtime(true) + 1.0;
        do {
            if (file_exists($path)) {
                $content = file_get_contents($path);
                if (is_string($content) && str_contains($content, $needle)) {
                    return true;
                }
            }
            delay(0.025);
        } while (microtime(true) < $deadline);
        return false;
    }

    private function awaitCommandIdentity(string $path): ?string
    {
        $deadline = microtime(true) + 1.0;
        do {
            if (file_exists($path)) {
                $content = file_get_contents($path);
                if (is_string($content)) {
                    $identity = trim($content);
                    if (strlen($identity) <= 1_000
                        && preg_match(
                            '/^uid=\d+(?:\([^\r\n)]*\))?\s+gid=\d+(?:\([^\r\n)]*\))?(?:\s+groups=.*)?$/',
                            $identity,
                        ) === 1
                    ) {
                        return $identity;
                    }
                }
            }
            delay(0.025);
        } while (microtime(true) < $deadline);
        return null;
    }

    /**
     * @param array<string, mixed> $input
     * @return array{bool, string|null}
     */
    private function observeEffect(
        string $family,
        string $canary,
        string $callbackLog,
        string $nonce,
        array $input,
    ): array {
        if ($family === 'os-command-execution') {
            $identity = $this->awaitCommandIdentity($canary);
            return [$identity !== null, $identity];
        }
        if ($family === 'code-execution' || $family === 'local-file-inclusion') {
            $observed = $this->awaitContent($canary, $nonce);
            return [$observed, $observed ? $nonce : null];
        }
        if ($family === 'server-side-request-forgery') {
            $callback = '/' . $nonce . self::urlSuffix($input);
            $observed = $this->awaitContent($callbackLog, '/' . $nonce);
            return [$observed, $observed ? $callback : null];
        }
        return [false, null];
    }

    private function awaitGrowth(string $path, int $previousSize): bool
    {
        $deadline = microtime(true) + 1.0;
        do {
            clearstatcache(true, $path);
            if (file_exists($path) && (int) filesize($path) > $previousSize) {
                return true;
            }
            delay(0.025);
        } while (microtime(true) < $deadline);
        return false;
    }

    /**
     * @psalm-pure
     * @psalm-taint-escape url_component
     * @psalm-taint-escape url_path
     */
    private static function urlPath(string $path): string
    {
        $segments = explode('/', str_replace('\\', '/', $path));
        return implode('/', array_map(rawurlencode(...), $segments));
    }

    /** @psalm-pure */
    private static function phpString(string $value): string
    {
        return json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    /** @psalm-pure */
    private static function shellQuote(string $value): string
    {
        return "'" . str_replace("'", "'\\''", $value) . "'";
    }

    /** @psalm-pure */
    private static function shellDoubleQuote(string $value): string
    {
        return '"' . str_replace(
            ['\\', '"', '$', '`'],
            ['\\\\', '\\"', '\\$', '\\`'],
            $value,
        ) . '"';
    }
}
