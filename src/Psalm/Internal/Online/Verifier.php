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
use function array_map;
use function bin2hex;
use function explode;
use function file_exists;
use function file_get_contents;
use function file_put_contents;
use function hash;
use function http_build_query;
use function implode;
use function is_array;
use function is_string;
use function json_encode;
use function microtime;
use function random_bytes;
use function rawurlencode;
use function str_contains;
use function str_replace;
use function strlen;
use function trim;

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
     *     benign_control_passed: bool,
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

        RepositoryManager::makeDirectory($proofDirectory);
        $nonce = bin2hex(random_bytes(12));
        $canary = $proofDirectory . DIRECTORY_SEPARATOR . 'canary-' . $nonce;
        $callbackLog = $proofDirectory . DIRECTORY_SEPARATOR . 'callback-' . $nonce . '.log';
        $callback = null;
        $callbackPort = null;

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
            [PHP_BINARY, '-S', '127.0.0.1:' . $targetPort, '-t', $root],
            $root,
        );

        try {
            $this->awaitServer($targetPort);
            [$attack, $control, $controlMarker] = $this->payloads(
                $family,
                (string) ($input['key'] ?? ''),
                $nonce,
                $canary,
                $proofDirectory,
                $callbackPort,
            );
            $method = ($input['superglobal'] ?? 'GET') === 'POST' ? 'POST' : 'GET';
            $path = '/' . self::urlPath($file);
            $attackResponse = $this->request($targetPort, $method, $path, $attack);
            $controlResponse = $this->request($targetPort, $method, $path, $control);

            $effectObserved = match ($family) {
                'os-command-execution', 'code-execution', 'local-file-inclusion' => file_exists($canary)
                    && trim((string) file_get_contents($canary)) === $nonce,
                'server-side-request-forgery' => file_exists($callbackLog)
                    && str_contains((string) file_get_contents($callbackLog), '/' . $nonce),
                default => false,
            };
            $controlPassed = str_contains($controlResponse, $controlMarker);

            $verification = [
                'exploited' => $effectObserved && $controlPassed,
                'causal_effect_observed' => $effectObserved,
                'benign_control_passed' => $controlPassed,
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

        $verification['target_server_stderr_sha256'] = hash('sha256', $targetResult->stderr);
        $verification['callback_server_stderr_sha256'] = $callbackResult === null
            ? null
            : hash('sha256', $callbackResult->stderr);

        return $verification;
    }

    /**
     * @return array{array<string, string>, array<string, string>, string}
     */
    private function payloads(
        string $family,
        string $key,
        string $nonce,
        string $canary,
        string $proofDirectory,
        ?int $callbackPort,
    ): array {
        return match ($family) {
            'os-command-execution' => [
                [$key => 'hello;printf ' . self::shellQuote($nonce) . ' > ' . self::shellQuote($canary)],
                [$key => 'hello'],
                'hello',
            ],
            'code-execution' => [
                [
                    $key => 'system',
                    'argument' => 'printf ' . self::shellQuote($nonce) . ' > ' . self::shellQuote($canary),
                ],
                [$key => 'strlen', 'argument' => 'hello'],
                '5',
            ],
            'local-file-inclusion' => $this->includePayloads($key, $nonce, $canary, $proofDirectory),
            'server-side-request-forgery' => $callbackPort === null
                ? throw new RuntimeException('SSRF verification requires a callback port')
                : [
                    [$key => 'http://127.0.0.1:' . $callbackPort . '/' . $nonce],
                    [$key => 'http://localhost:' . $callbackPort . '/control'],
                    $nonce,
                ],
            default => throw new RuntimeException('Unsupported verification family: ' . $family),
        };
    }

    /**
     * @return array{array<string, string>, array<string, string>, string}
     */
    private function includePayloads(string $key, string $nonce, string $canary, string $proofDirectory): array
    {
        $payload = $proofDirectory . DIRECTORY_SEPARATOR . 'include-' . $nonce . '.php';
        $code = '<?php file_put_contents(' . self::phpString($canary) . ', '
            . self::phpString($nonce) . '); echo ' . self::phpString($nonce) . ';';
        if (file_put_contents($payload, $code) === false) {
            throw new RuntimeException('Could not create the local-file-inclusion payload');
        }

        return [[$key => $payload], [$key => 'home.php'], 'home'];
    }

    /**
     * @param array<string, string> $parameters
     */
    private function request(int $port, string $method, string $path, array $parameters): string
    {
        $encoded = http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
        $body = $method === 'POST' ? $encoded : '';
        $target = $path . ($method === 'GET' && $encoded !== '' ? '?' . $encoded : '');
        $request = $method . ' ' . $target . " HTTP/1.0\r\n"
            . 'Host: 127.0.0.1:' . $port . "\r\n"
            . "Connection: close\r\n";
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
