<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Amp\CancelledException;
use Amp\Socket\ConnectException;
use Amp\Socket\InternetAddress;
use Amp\TimeoutCancellation;
use RuntimeException;

use function Amp\ByteStream\buffer;
use function Amp\Socket\connect;
use function Amp\Socket\listen;
use function Amp\delay;
use function abs;
use function array_map;
use function array_splice;
use function base64_encode;
use function bin2hex;
use function explode;
use function file_exists;
use function file_get_contents;
use function file_put_contents;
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
use const PHP_BINARY;
use const PHP_QUERY_RFC3986;

/** @internal */
final class Verifier
{
    public function __construct(
        private readonly ProcessRunner $processRunner,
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
     *     method: 'GET'|'POST',
     *     endpoint: string,
     *     attack_parameters: array<string, string>,
     *     control_parameters: array<string, string>,
     *     attack_response_sha256: string,
     *     control_response_sha256: string,
     *     nonce: string,
     *     target_server_stderr_sha256: string,
     *     callback_server_stderr_sha256: ?string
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
        $callableName = 'psalm_online_callable_' . $nonce;
        $prepend = $proofDirectory . DIRECTORY_SEPARATOR . 'prepend-' . $nonce . '.php';
        $prependCode = '<?php function ' . $callableName . '(...$_psalmOnlineIgnored): void { file_put_contents('
            . self::phpString($canary) . ', ' . self::phpString($nonce) . '); }';
        if (file_put_contents($prepend, $prependCode) === false) {
            throw new RuntimeException('Could not create the callable verification helper');
        }
        $instrumentation = self::instrumentSink($finding, $root, $sinkMarker, $nonce);
        $callback = null;
        $callbackPort = null;

        try {
            if ($family === 'server-side-request-forgery') {
                $callbackPort = self::availablePort();
                $router = $proofDirectory . DIRECTORY_SEPARATOR . 'callback-router-' . $nonce . '.php';
                $routerCode = '<?php file_put_contents('
                    . self::phpString($callbackLog)
                    . ', (string) ($_SERVER["REQUEST_URI"] ?? "") . "\\n", FILE_APPEND); '
                    . 'header("Content-Type: text/plain"); echo '
                    . self::phpString($nonce)
                    . ';';
                if (file_put_contents($router, $routerCode) === false) {
                    throw new RuntimeException('Could not create the SSRF callback router');
                }
                $callback = $this->processRunner->start(
                    [PHP_BINARY, '-S', '127.0.0.1:' . $callbackPort, $router],
                    $proofDirectory,
                );
                $this->awaitServer($callbackPort);
            }

            $targetPort = self::availablePort();
            $target = $this->processRunner->start(
                [
                    PHP_BINARY,
                    '-d',
                    'auto_prepend_file=' . $prepend,
                    '-S',
                    '127.0.0.1:' . $targetPort,
                    '-t',
                    $root,
                ],
                $root,
            );
            try {
                $this->awaitServer($targetPort);
                [$attack, $control] = $this->payloads(
                    $family,
                    $input,
                    $nonce,
                    $canary,
                    $proofDirectory,
                    $callbackPort,
                    $callableName,
                );
                $method = ($input['superglobal'] ?? 'GET') === 'POST' ? 'POST' : 'GET';
                $entrypoint = is_string($input['endpoint_file'] ?? null) && $input['endpoint_file'] !== ''
                    ? $input['endpoint_file']
                    : $file;
                $path = '/' . self::urlPath($entrypoint);

                self::unlinkIfExists($sinkMarker);
                self::unlinkIfExists($canary);
                self::unlinkIfExists($callbackLog);
                $attackResponse = $this->request($targetPort, $method, $path, $attack, $input);
                $attackSinkReached = file_exists($sinkMarker);
                $effectObserved = match ($family) {
                    'os-command-execution', 'code-execution', 'local-file-inclusion' => file_exists($canary)
                        && trim((string) file_get_contents($canary)) === $nonce,
                    'server-side-request-forgery' => file_exists($callbackLog)
                        && str_contains((string) file_get_contents($callbackLog), '/' . $nonce),
                    default => false,
                };

                self::unlinkIfExists($sinkMarker);
                self::unlinkIfExists($canary);
                self::unlinkIfExists($callbackLog);
                $controlResponse = $this->request($targetPort, $method, $path, $control, $input);
                $controlSinkReached = file_exists($sinkMarker);
                $controlPassed = $controlSinkReached;

                $verification = [
                    'exploited' => $attackSinkReached && $effectObserved && $controlPassed,
                    'causal_effect_observed' => $effectObserved,
                    'attack_sink_reached' => $attackSinkReached,
                    'benign_control_passed' => $controlPassed,
                    'control_sink_reached' => $controlSinkReached,
                    'method' => $method,
                    'endpoint' => $path,
                    'attack_parameters' => $attack,
                    'control_parameters' => $control,
                    'attack_response_sha256' => hash('sha256', $attackResponse),
                    'control_response_sha256' => hash('sha256', $controlResponse),
                    'nonce' => $nonce,
                ];
            } finally {
                $targetResult = $target->stop();
                $callbackResult = $callback?->stop();
            }
        } finally {
            if (file_put_contents($instrumentation['file'], $instrumentation['code']) === false) {
                throw new RuntimeException('Could not restore the instrumented sink file');
            }
        }

        /** @psalm-suppress PossiblyUndefinedVariable The code below is reached only after the inner finally. */
        $verification['target_server_stderr_sha256'] = hash('sha256', $targetResult->stderr);
        /** @psalm-suppress PossiblyUndefinedVariable The code below is reached only after the inner finally. */
        $verification['callback_server_stderr_sha256'] = $callbackResult === null
            ? null
            : hash('sha256', $callbackResult->stderr);

        return $verification;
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
        ?int $callbackPort,
        string $callableName,
    ): array {
        $key = is_string($input['key'] ?? null) ? $input['key'] : '';
        $controlCallable = is_string($input['control_callable'] ?? null)
            ? $input['control_callable']
            : 'strlen';
        $controlUrl = is_string($input['control_url'] ?? null)
            ? $input['control_url']
            : 'http://localhost:' . $callbackPort . '/control';
        return match ($family) {
            'os-command-execution' => [
                [$key => self::encodeInput(
                    $input,
                    'hello;printf ' . self::shellQuote($nonce) . ' > ' . self::shellQuote($canary),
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
            'local-file-inclusion' => $this->includePayloads($input, $key, $nonce, $canary, $proofDirectory),
            'server-side-request-forgery' => $callbackPort === null
                ? throw new RuntimeException('SSRF verification requires a callback port')
                : [
                    [$key => self::encodeInput(
                        $input,
                        'http://127.0.0.1:' . $callbackPort . '/' . $nonce . self::urlSuffix($input),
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
    ): array {
        $payload = $proofDirectory . DIRECTORY_SEPARATOR . 'include-' . $nonce . '.php';
        $code = '<?php file_put_contents(' . self::phpString($canary) . ', '
            . self::phpString($nonce) . '); echo ' . self::phpString($nonce) . ';';
        if (file_put_contents($payload, $code) === false) {
            throw new RuntimeException('Could not create the local-file-inclusion payload');
        }

        $suffix = is_string($input['sink_suffix'] ?? null) ? $input['sink_suffix'] : '';
        $attack = $suffix !== '' && str_ends_with($payload, $suffix)
            ? substr($payload, 0, -strlen($suffix))
            : $payload;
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
     * @param array<string, mixed> $finding
     * @return array{file: string, code: string}
     */
    private static function instrumentSink(array $finding, string $root, string $marker, string $nonce): array
    {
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

    private static function availablePort(): int
    {
        $server = listen('127.0.0.1:0');
        $address = $server->getAddress();
        $server->close();
        if (!$address instanceof InternetAddress) {
            throw new RuntimeException('Could not allocate a TCP port');
        }

        return $address->getPort();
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
}
