<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Amp\Sync\LocalMutex;
use Composer\Semver\Semver;
use FilesystemIterator;
use JsonException;
use PhpToken;
use RecursiveCallbackFilterIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;
use Throwable;
use stdClass;

use function Amp\delay;

use function array_filter;
use function array_key_first;
use function array_keys;
use function array_map;
use function array_slice;
use function array_values;
use function base64_encode;
use function basename;
use function bin2hex;
use function count;
use function dirname;
use function file_get_contents;
use function file_put_contents;
use function get_object_vars;
use function hash;
use function hrtime;
use function implode;
use function in_array;
use function is_array;
use function is_file;
use function is_int;
use function is_string;
use function json_decode;
use function json_encode;
use function microtime;
use function preg_match;
use function preg_split;
use function random_bytes;
use function realpath;
use function spl_object_id;
use function str_contains;
use function str_replace;
use function str_starts_with;
use function strlen;
use function strtolower;
use function substr;
use function trim;

use const DIRECTORY_SEPARATOR;
use const JSON_PRETTY_PRINT;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const T_CLASS;
use const T_DOUBLE_COLON;
use const T_ENUM;
use const T_FUNCTION;
use const T_INTERFACE;
use const T_NEW;
use const T_NULLSAFE_OBJECT_OPERATOR;
use const T_OBJECT_OPERATOR;
use const T_STRING;
use const T_TRAIT;

/**
 * Builds and launches the repository's declared application stack in Docker. A declared stack that fails to build
 * falls back to the generated PHP container, and the stack metadata records why. There is deliberately no host-PHP
 * fallback.
 *
 * @internal
 */
final class StackLauncher
{
    private const CLEANUP_TIMEOUT_SECONDS = 10;

    private readonly LocalMutex $runtimeImageMutex;
    private readonly LocalMutex $browserImageMutex;

    /** @var array<string, string> */
    private array $dependencyInstallFailures = [];

    /** @var array<int, RunningStack> */
    private array $runningStacks = [];

    /** @var array<string, list<non-empty-list<string>>> */
    private array $pendingLaunchCleanup = [];

    public function __construct(
        private readonly ProcessRunner $processRunner,
        private readonly int $buildTimeout,
        private readonly int $launchTimeout,
    ) {
        $this->runtimeImageMutex = new LocalMutex();
        $this->browserImageMutex = new LocalMutex();
    }

    /**
     * @param array<string, string> $parameters
     * @param array<string, mixed> $input
     */
    public function runBrowser(
        RunningStack $stack,
        string $method,
        string $path,
        array $parameters,
        array $input,
        string $buildDirectory,
        string $root,
    ): void {
        $network = $stack->metadata['network'] ?? null;
        if (!is_string($network) || $network === '') {
            throw new RuntimeException('operational-failure: verification stack has no browser network');
        }
        $browserHost = $stack->metadata['browser_host'] ?? null;
        $containerPort = $stack->metadata['container_port'] ?? null;
        if (!is_string($browserHost) || $browserHost === '' || !is_int($containerPort)) {
            throw new RuntimeException('operational-failure: verification stack has no browser endpoint');
        }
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
        $plan = base64_encode(json_encode([
            'url' => 'http://' . $browserHost . ':' . $containerPort . $path,
            'method' => $method,
            'parameters' => $parameters,
            'cookies' => array_map(
                static fn(string $name, string $value): array => ['name' => $name, 'value' => $value],
                array_keys($cookies),
                $cookies,
            ),
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
        $image = $this->browserImage($buildDirectory, $root);
        $result = $this->processRunner->run(
            [
                'docker', 'run', '--rm', '--network', $network,
                '--read-only', '--tmpfs', '/tmp:rw,noexec,nosuid,size=128m',
                '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                '--pids-limit', '512', '--memory', '1g', '--cpus', '1',
                '--env', 'PSALM_BROWSER_PLAN',
                $image,
                'node', '/psalm-online-browser.js',
            ],
            $root,
            $this->launchTimeout,
            ['PSALM_BROWSER_PLAN' => $plan],
        );
        if ($result->exitCode !== 0) {
            throw new RuntimeException(
                'operational-failure: XSS browser failed: ' . trim($result->stderr . "\n" . $result->stdout),
            );
        }
    }

    /** @param array<string, mixed> $finding */
    public function launch(
        string $root,
        string $proofDirectory,
        string $callbackRouter,
        array $finding,
        bool $allowDeclaredCompose,
    ): RunningStack {
        $this->requireDocker();
        $suffix = strtolower(bin2hex(random_bytes(6)));
        $network = 'psalm-online-' . $suffix;
        $callback = 'psalm-online-callback-' . $suffix;
        $cleanup = [];

        $this->checked(['docker', 'network', 'create', $network], $root, $this->launchTimeout);
        $cleanup[] = ['docker', 'network', 'rm', $network];
        // The coordinator retries this list if a signal prevents the launch fiber from cleaning it up.
        $this->pendingLaunchCleanup[$network] =& $cleanup;

        try {
            $cleanup = [
                ['docker', 'rm', '-f', $callback],
                ...$cleanup,
            ];
            $this->startCallback($network, $callback, $proofDirectory, $callbackRouter, $root);

            $declaredCompose = self::composeManifest($root);
            $compose = $allowDeclaredCompose ? $declaredCompose : null;
            $dockerfile = $compose === null ? self::dockerfile($root, $finding) : null;
            $fallback = !$allowDeclaredCompose && $declaredCompose !== null
                ? [
                    'declared_compose_policy' => 'disabled-for-untrusted-repository',
                ]
                : [];
            if ($compose !== null || $dockerfile !== null) {
                $base = $cleanup;
                try {
                    $stack = $compose !== null
                        ? $this->launchCompose(
                            $root,
                            $proofDirectory,
                            $finding,
                            $compose,
                            $network,
                            $suffix,
                            $cleanup,
                        )
                        : $this->launchDockerfile(
                            $root,
                            $proofDirectory,
                            $dockerfile,
                            $network,
                            $suffix,
                            $cleanup,
                            $fallback,
                        );
                    unset($this->pendingLaunchCleanup[$network]);
                    return $stack;
                } catch (RunDeadlineReached $e) {
                    throw $e;
                } catch (RuntimeException $e) {
                    // The commands the declared strategy added come first in $cleanup.
                    $strategyCleanup = array_slice($cleanup, 0, count($cleanup) - count($base));
                    if ($strategyCleanup !== []) {
                        $failedStrategy = new RunningStack(
                            $this->processRunner,
                            0,
                            '',
                            [],
                            $strategyCleanup,
                            $this->launchTimeout,
                        );
                        $failedStrategy->stop();
                        if (!$failedStrategy->isStopped()) {
                            $base = [...$strategyCleanup, ...$base];
                        }
                    }
                    $cleanup = $base;
                    $failure = $e instanceof StackBuildFailed
                        ? ['declared_build_failure' => self::failureSummary($e->getMessage())]
                        : ['declared_launch_failure' => self::failureSummary($e->getMessage())];
                    $fallback = [
                        ...$fallback,
                        'declared_strategy' => $compose !== null ? 'compose' : 'dockerfile',
                        ...$failure,
                    ];
                }
            }

            try {
                $stack = $this->launchPhpProject(
                    $root,
                    $proofDirectory,
                    $finding,
                    $network,
                    $suffix,
                    $cleanup,
                    $fallback,
                );
                unset($this->pendingLaunchCleanup[$network]);
                return $stack;
            } catch (RuntimeException $e) {
                if (isset($fallback['declared_compose_policy'])) {
                    throw new RuntimeException(
                        'operational-failure: the repository Compose stack was disabled for an untrusted repository '
                        . 'and the generated PHP stack failed: ' . $e->getMessage(),
                        0,
                        $e,
                    );
                }
                $declaredFailure = $fallback['declared_build_failure']
                    ?? $fallback['declared_launch_failure']
                    ?? null;
                if (!isset($fallback['declared_strategy']) || $declaredFailure === null) {
                    throw $e;
                }
                throw new RuntimeException(
                    'operational-failure: the declared ' . $fallback['declared_strategy'] . ' stack failed ('
                    . $declaredFailure . ') and the generated PHP stack failed too: '
                    . $e->getMessage(),
                    0,
                    $e,
                );
            }
        } catch (Throwable $e) {
            if ($cleanup === []) {
                throw $e;
            }
            $failedLaunch = new RunningStack(
                $this->processRunner,
                0,
                '',
                [],
                $cleanup,
                $this->launchTimeout,
            );
            $failedLaunch->stop();
            if ($failedLaunch->isStopped()) {
                unset($this->pendingLaunchCleanup[$network]);
            }
            if ($e instanceof RuntimeException
                && !$e instanceof RunDeadlineReached
                && !$e instanceof RunInterrupted
                && !$e instanceof RepositoryStackUnavailable
            ) {
                throw new RepositoryStackUnavailable($e->getMessage(), 0, $e);
            }
            throw $e;
        }
    }

    public function stopAll(): void
    {
        $deadline = hrtime(true) + self::CLEANUP_TIMEOUT_SECONDS * 1_000_000_000;
        for ($attempt = 0; $attempt < 3; $attempt++) {
            foreach ($this->pendingLaunchCleanup as $network => $cleanup) {
                if ($cleanup === []) {
                    unset($this->pendingLaunchCleanup[$network]);
                    continue;
                }
                $failedLaunch = new RunningStack(
                    $this->processRunner,
                    0,
                    '',
                    [],
                    $cleanup,
                    $this->launchTimeout,
                    function (RunningStack $_stopped) use ($network): void {
                        unset($this->pendingLaunchCleanup[$network]);
                    },
                );
                $failedLaunch->stop($deadline);
            }
            foreach ($this->runningStacks as $stack) {
                $stack->stop($deadline);
            }
            if ($this->pendingLaunchCleanup === [] && $this->runningStacks === []) {
                return;
            }
            delay(0.1);
        }
    }

    /**
     * @param array<string, scalar|null> $metadata
     * @param non-empty-list<non-empty-list<string>> $cleanup
     * @psalm-capabilities read-props|write-this-props|write-refs
     */
    private function runningStack(
        int $port,
        string $documentRoot,
        array $metadata,
        array $cleanup,
    ): RunningStack {
        $stack = new RunningStack(
            $this->processRunner,
            $port,
            $documentRoot,
            $metadata,
            $cleanup,
            $this->launchTimeout,
            function (RunningStack $stopped): void {
                unset($this->runningStacks[spl_object_id($stopped)]);
            },
        );
        $this->runningStacks[spl_object_id($stack)] = $stack;
        return $stack;
    }

    private function requireDocker(): void
    {
        $result = $this->processRunner->run(
            ['docker', 'info', '--format', '{{.ServerVersion}}'],
            '/',
            $this->launchTimeout,
        );
        if ($result->exitCode !== 0 || trim($result->stdout) === '') {
            throw new RuntimeException('operational-failure: Docker is required to build the real application stack');
        }
    }

    private function browserImage(string $buildDirectory, string $root): string
    {
        $script = <<<'JS'
const { chromium } = require('playwright');
(async () => {
  const plan = JSON.parse(Buffer.from(process.env.PSALM_BROWSER_PLAN, 'base64').toString('utf8'));
  const browser = await chromium.launch({ args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const origin = new URL(plan.url).origin;
  if (Array.isArray(plan.cookies) && plan.cookies.length > 0) {
    await context.addCookies(plan.cookies.map(cookie => ({ ...cookie, url: origin })));
  }
  const page = await context.newPage();
  page.on('dialog', dialog => dialog.dismiss().catch(() => {}));
  page.on('pageerror', () => {});
  if (plan.method === 'POST') {
    await page.goto('about:blank');
    await page.evaluate(({ url, parameters }) => {
      const form = document.createElement('form');
      form.method = 'POST';
      form.action = url;
      for (const [name, value] of Object.entries(parameters)) {
        const input = document.createElement('input');
        input.name = name;
        input.value = value;
        form.appendChild(input);
      }
      document.body.appendChild(form);
      form.submit();
    }, plan);
    await page.waitForLoadState('load', { timeout: 8000 }).catch(() => {});
  } else {
    const url = new URL(plan.url);
    for (const [name, value] of Object.entries(plan.parameters)) url.searchParams.append(name, value);
    await page.goto(url.href, { waitUntil: 'load', timeout: 8000 }).catch(() => {});
  }
  await page.waitForTimeout(250);
  await page.locator('a[href]').evaluateAll(links => links.forEach(link => link.click())).catch(() => {});
  await page.waitForTimeout(1250);
  await browser.close();
})().then(() => process.exit(0), error => { console.error(error); process.exit(2); });
JS;
        $definition = "FROM mcr.microsoft.com/playwright:v1.49.1-jammy\n"
            . "RUN mkdir -p /opt/psalm-browser && cd /opt/psalm-browser && npm init -y >/dev/null 2>&1 "
            . "&& PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install playwright@1.49.1 --no-audit --no-fund\n"
            . 'RUN echo ' . base64_encode($script) . " | base64 -d > /psalm-online-browser.js\n"
            . "ENV NODE_PATH=/opt/psalm-browser/node_modules\n";
        $image = 'psalm-online-browser:' . substr(hash('sha256', $definition), 0, 16);
        $existing = $this->processRunner->run(
            ['docker', 'image', 'inspect', $image],
            $root,
            $this->launchTimeout,
        );
        if ($existing->exitCode === 0) {
            return $image;
        }

        $lock = $this->browserImageMutex->acquire();
        try {
            $existing = $this->processRunner->run(
                ['docker', 'image', 'inspect', $image],
                $root,
                $this->launchTimeout,
            );
            if ($existing->exitCode === 0) {
                return $image;
            }
            $context = $buildDirectory . DIRECTORY_SEPARATOR . 'browser-image';
            RepositoryManager::makeDirectory($context);
            $dockerfile = $context . DIRECTORY_SEPARATOR . 'Dockerfile';
            if (file_put_contents($dockerfile, $definition) === false) {
                throw new RuntimeException('Could not create the XSS browser Dockerfile');
            }
            $this->checked(
                ['docker', 'build', '--force-rm', '--tag', $image, '--file', $dockerfile, $context],
                $root,
                $this->buildTimeout,
            );
        } finally {
            $lock->release();
        }

        return $image;
    }

    private function startCallback(
        string $network,
        string $name,
        string $proofDirectory,
        string $router,
        string $root,
    ): void {
        $command = [
            'docker', 'run', '--detach', '--name', $name,
            '--network', $network, '--network-alias', 'psalm-online-callback',
            '--read-only', '--tmpfs', '/tmp:rw,noexec,nosuid,size=16m',
            '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '--pids-limit', '64', '--memory', '128m', '--cpus', '0.25',
            '--volume', $proofDirectory . ':/proof:rw',
            'php:8.3-cli-alpine',
            'php', '-S', '0.0.0.0:8080', '/proof/' . basename($router),
        ];
        $this->checked($command, $root, $this->buildTimeout);
    }

    /**
     * @param array<string, mixed> $finding
     * @param list<non-empty-list<string>> $cleanup
     */
    private function launchCompose(
        string $root,
        string $proofDirectory,
        array $finding,
        string $manifest,
        string $network,
        string $suffix,
        array &$cleanup,
    ): RunningStack {
        $configResult = $this->checked(
            ['docker', 'compose', '--project-directory', $root, '-f', $manifest, 'config', '--format', 'json'],
            $root,
            $this->launchTimeout,
        );
        try {
            /** @var mixed $decoded */
            $decoded = json_decode($configResult->stdout, true, 512, JSON_THROW_ON_ERROR);
            /** @var mixed $resolvedModel */
            $resolvedModel = json_decode($configResult->stdout, false, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new RuntimeException('operational-failure: Compose did not produce a valid resolved model', 0, $e);
        }
        if (!is_array($decoded)
            || !is_array($decoded['services'] ?? null)
            || !$resolvedModel instanceof stdClass
            || !isset($resolvedModel->services)
            || !$resolvedModel->services instanceof stdClass
        ) {
            throw new RuntimeException('operational-failure: Compose has no services');
        }
        /** @var array<string, array<string, mixed>> $services */
        $services = $decoded['services'];
        if ($services === []) {
            throw new RuntimeException('operational-failure: Compose has no valid services');
        }

        $service = self::composeService($root, $finding, $services);
        $definition = $services[$service];
        $port = self::composeTargetPort($definition);
        if ($port === null) {
            throw new RuntimeException('operational-failure: Selected Compose service does not declare an HTTP port');
        }

        $serviceModels = get_object_vars($resolvedModel->services);
        $definitionModel = $serviceModels[$service] ?? null;
        if (!$definitionModel instanceof stdClass) {
            throw new RuntimeException('operational-failure: Selected Compose service has no resolved model');
        }
        $definitionModel->ports = [(object) [
            'target' => $port,
            'host_ip' => '127.0.0.1',
            'protocol' => 'tcp',
        ]];
        $volumes = isset($definitionModel->volumes) && is_array($definitionModel->volumes)
            ? $definitionModel->volumes
            : [];
        $volumes[] = (object) [
            'type' => 'bind',
            'source' => $proofDirectory,
            'target' => '/psalm-online-proof',
            'read_only' => false,
        ];
        $definitionModel->volumes = $volumes;
        $networks = isset($definitionModel->networks) && $definitionModel->networks instanceof stdClass
            ? $definitionModel->networks
            : new stdClass();
        $networks->psalm_online_controller = new stdClass();
        $definitionModel->networks = $networks;
        $resolvedModel->services->{$service} = $definitionModel;
        $allNetworks = isset($resolvedModel->networks) && $resolvedModel->networks instanceof stdClass
            ? $resolvedModel->networks
            : new stdClass();
        $allNetworks->psalm_online_controller = (object) ['external' => true, 'name' => $network];
        $resolvedModel->networks = $allNetworks;
        $resolved = $proofDirectory . DIRECTORY_SEPARATOR . 'compose-' . $suffix . '.json';
        file_put_contents(
            $resolved,
            json_encode($resolvedModel, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
        );
        $project = 'psalmonline' . $suffix;
        $composeCommand = ['docker', 'compose', '-p', $project, '-f', $resolved];
        $cleanup = [
            [...$composeCommand, 'down', '--volumes', '--remove-orphans', '--rmi', 'local'],
            ...$cleanup,
        ];
        $this->built([...$composeCommand, 'up', '--build', '--detach'], $root);
        $published = $this->composePort($composeCommand, $service, $port, $root);

        return $this->runningStack(
            $published,
            '',
            [
                'strategy' => 'compose',
                'service' => $service,
                'container_port' => $port,
                'network' => $network,
                'browser_host' => $service,
            ],
            $cleanup,
        );
    }

    /**
     * @param list<non-empty-list<string>> $cleanup
     * @param array<string, string> $fallback
     */
    private function launchDockerfile(
        string $root,
        string $proofDirectory,
        string $dockerfile,
        string $network,
        string $suffix,
        array &$cleanup,
        array $fallback,
    ): RunningStack {
        $context = dirname($dockerfile);
        $image = 'psalm-online-project:' . $suffix;
        $name = 'psalm-online-project-' . $suffix;
        $this->built(
            ['docker', 'build', '--pull', '--force-rm', '--tag', $image, '--file', $dockerfile, $context],
            $root,
        );
        $cleanup = [
            ['docker', 'rm', '-f', $name],
            ['docker', 'image', 'rm', '-f', $image],
            ...$cleanup,
        ];
        $port = $this->imagePort($image, $dockerfile, $root);
        $this->checked(
            self::dockerRun($name, $network, $proofDirectory, $image, $port),
            $root,
            $this->launchTimeout,
        );
        $published = $this->containerPort($name, $port, $root);
        $this->requireStableContainer($name, $root);

        return $this->runningStack(
            $published,
            '',
            [
                'strategy' => 'dockerfile',
                'container_port' => $port,
                'network' => $network,
                'browser_host' => $name,
                ...$fallback,
            ],
            $cleanup,
        );
    }

    /**
     * @param array<string, mixed> $finding
     * @param list<non-empty-list<string>> $cleanup
     * @param array<string, string> $fallback
     */
    private function launchPhpProject(
        string $root,
        string $proofDirectory,
        array $finding,
        string $network,
        string $suffix,
        array &$cleanup,
        array $fallback,
    ): RunningStack {
        $endpoint = is_array($finding['input'] ?? null) && is_string($finding['input']['endpoint_file'] ?? null)
            ? $finding['input']['endpoint_file']
            : null;
        if ($endpoint === null || !is_file($root . DIRECTORY_SEPARATOR . $endpoint)) {
            throw new RuntimeException(
                'operational-failure: repository has no declared stack and no executable PHP HTTP entrypoint',
            );
        }

        $documentRoot = is_file($root . DIRECTORY_SEPARATOR . 'public' . DIRECTORY_SEPARATOR . 'index.php')
            ? 'public'
            : '';
        $phpVersion = self::selectPhpVersion($root);
        $runtimeImage = $this->phpRuntimeImage($proofDirectory, $phpVersion, $root);
        $name = 'psalm-online-php-project-' . $suffix;
        $initializer = 'psalm-online-php-initialize-' . $suffix;
        $workspace = 'psalm-online-php-workspace-' . $suffix;
        $dependencyFailure = $proofDirectory . DIRECTORY_SEPARATOR . 'generated-dependency-install-failure.txt';
        $knownDependencyFailure = $this->dependencyInstallFailures[$root] ?? null;
        if ($knownDependencyFailure !== null) {
            file_put_contents($dependencyFailure, $knownDependencyFailure);
        }
        $this->checked(['docker', 'volume', 'create', $workspace], $root, $this->launchTimeout);
        $cleanup = [
            ['docker', 'rm', '-f', $initializer],
            ['docker', 'rm', '-f', $name],
            ['docker', 'volume', 'rm', '-f', $workspace],
            ...$cleanup,
        ];
        $this->checked(
            self::phpProjectInitializer(
                $initializer,
                $network,
                $root,
                $proofDirectory,
                $workspace,
                $runtimeImage,
                $phpVersion,
                $knownDependencyFailure === null,
            ),
            $root,
            $this->buildTimeout,
        );
        // `docker run --rm` removed the successful initializer. Keep its forced removal only on the failure path.
        $cleanup = [
            ['docker', 'rm', '-f', $name],
            ['docker', 'volume', 'rm', '-f', $workspace],
            ...array_slice($cleanup, 3),
        ];
        $this->checked(
            self::phpProjectRun(
                $name,
                $network,
                $proofDirectory,
                $workspace,
                $runtimeImage,
                $documentRoot,
            ),
            $root,
            $this->launchTimeout,
        );
        $published = $this->containerPort($name, 8080, $root);
        $this->requireStableContainer($name, $root);
        $dependencyMetadata = [];
        if (is_file($dependencyFailure)) {
            $failure = file_get_contents($dependencyFailure);
            if (is_string($failure) && trim($failure) !== '') {
                $this->dependencyInstallFailures[$root] = $failure;
                $dependencyMetadata['generated_dependency_install_failure'] = self::failureSummary($failure);
            }
        }

        return $this->runningStack(
            $published,
            $documentRoot,
            [
                'strategy' => 'php-project-adapter',
                'container_port' => 8080,
                'network' => $network,
                'browser_host' => $name,
                'php_version' => $phpVersion,
                'runtime_image' => $runtimeImage,
                ...$dependencyMetadata,
                ...$fallback,
            ],
            $cleanup,
        );
    }

    private function phpRuntimeImage(string $proofDirectory, string $phpVersion, string $root): string
    {
        $definition = self::phpRuntimeDockerfile($phpVersion);
        $image = 'psalm-online-php-runtime:' . substr(hash('sha256', $definition), 0, 16);
        $existing = $this->processRunner->run(
            ['docker', 'image', 'inspect', $image],
            $root,
            $this->launchTimeout,
        );
        if ($existing->exitCode === 0) {
            return $image;
        }

        $lock = $this->runtimeImageMutex->acquire();
        try {
            $existing = $this->processRunner->run(
                ['docker', 'image', 'inspect', $image],
                $root,
                $this->launchTimeout,
            );
            if ($existing->exitCode === 0) {
                return $image;
            }

            $dockerfile = $proofDirectory . DIRECTORY_SEPARATOR . 'Dockerfile.php-runtime';
            file_put_contents($dockerfile, $definition);
            $this->checked(
                ['docker', 'build', '--force-rm', '--tag', $image, '--file', $dockerfile, $proofDirectory],
                $root,
                $this->buildTimeout,
            );
        } finally {
            $lock->release();
        }
        return $image;
    }

    /**
     * @return non-empty-list<string>
     * @psalm-pure
     */
    private static function dockerRun(
        string $name,
        string $network,
        string $proofDirectory,
        string $image,
        int $port,
    ): array {
        return [
            'docker', 'run', '--detach', '--name', $name,
            '--network', $network,
            '--tmpfs', '/tmp:rw,nosuid,size=128m',
            '--cap-drop', 'ALL', '--cap-add', 'CHOWN', '--cap-add', 'SETUID', '--cap-add', 'SETGID',
            '--security-opt', 'no-new-privileges',
            '--pids-limit', '256', '--memory', '2g', '--cpus', '2',
            '--volume', $proofDirectory . ':/psalm-online-proof:rw',
            '--publish', '127.0.0.1::' . $port,
            $image,
        ];
    }

    /**
     * Copy a repository into an ephemeral volume instead of a Docker image layer. The volume is removed with the
     * verification stack, so a long run cannot retain one complete image and build cache for every finding.
     *
     * @return non-empty-list<string>
     * @psalm-pure
     */
    private static function phpProjectInitializer(
        string $name,
        string $network,
        string $root,
        string $proofDirectory,
        string $workspace,
        string $runtimeImage,
        string $phpVersion,
        bool $installDependencies,
    ): array {
        $composer = $phpVersion === '5.6' || !$installDependencies
            ? ''
            : 'if [ -f composer.json ] && [ ! -f vendor/autoload.php ]; then '
                . 'git config --global --add safe.directory /var/www/html; '
                . 'if composer install --no-interaction --prefer-dist --no-progress; then :; else '
                . 'status=$?; rm -rf vendor; '
                . 'printf "composer install exited %s\\n" "$status" '
                . '> /psalm-online-proof/generated-dependency-install-failure.txt; '
                . 'fi; '
                . 'fi; ';
        $initialize = 'set -eu; cp -R /source/. /var/www/html/; rm -rf /var/www/html/.git; '
            . 'cd /var/www/html; ' . $composer . 'chown -R www-data:www-data /var/www/html';

        return [
            'docker', 'run', '--rm', '--name', $name,
            '--network', $network,
            '--tmpfs', '/tmp:rw,nosuid,size=128m',
            '--cap-drop', 'ALL', '--cap-add', 'CHOWN', '--cap-add', 'SETUID', '--cap-add', 'SETGID',
            '--security-opt', 'no-new-privileges',
            '--pids-limit', '256', '--memory', '2g', '--cpus', '2',
            '--volume', $root . ':/source:ro',
            '--volume', $proofDirectory . ':/psalm-online-proof:rw',
            '--volume', $workspace . ':/var/www/html:rw',
            $runtimeImage,
            'sh', '-c', $initialize,
        ];
    }

    /**
     * @return non-empty-list<string>
     * @psalm-pure
     */
    private static function phpProjectRun(
        string $name,
        string $network,
        string $proofDirectory,
        string $workspace,
        string $runtimeImage,
        string $documentRoot,
    ): array {
        $root = $documentRoot === '' ? '/var/www/html' : '/var/www/html/' . $documentRoot;
        $start = "sed -ri 's!/var/www/html!" . $root
            . "!g' /etc/apache2/sites-available/000-default.conf; exec apache2-foreground";

        return [
            'docker', 'run', '--detach', '--name', $name,
            '--network', $network,
            '--tmpfs', '/tmp:rw,nosuid,size=128m',
            '--cap-drop', 'ALL', '--cap-add', 'CHOWN', '--cap-add', 'SETUID', '--cap-add', 'SETGID',
            '--security-opt', 'no-new-privileges',
            '--pids-limit', '256', '--memory', '2g', '--cpus', '2',
            '--volume', $proofDirectory . ':/psalm-online-proof:rw',
            '--volume', $workspace . ':/var/www/html:rw',
            '--publish', '127.0.0.1::8080',
            $runtimeImage,
            'sh', '-c', $start,
        ];
    }

    private function imagePort(string $image, string $dockerfile, string $root): int
    {
        $definition = file_get_contents($dockerfile);
        if (is_string($definition)
            && preg_match('/^\s*EXPOSE\s+(\d+)(?:\/tcp)?\s*$/mi', $definition, $declared) === 1
        ) {
            return isset($declared[1]) ? (int) $declared[1] : 0;
        }
        $result = $this->checked(
            ['docker', 'image', 'inspect', $image, '--format', '{{json .Config.ExposedPorts}}'],
            $root,
            $this->launchTimeout,
        );
        try {
            /** @var mixed $ports */
            $ports = json_decode(trim($result->stdout), true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new RuntimeException('operational-failure: Docker image ports could not be inspected', 0, $e);
        }
        if (!is_array($ports) || $ports === []) {
            throw new RuntimeException('operational-failure: Dockerfile image does not expose an HTTP port');
        }
        foreach (array_keys($ports) as $specification) {
            if (is_string($specification)
                && preg_match('/^(\d+)\/tcp$/', $specification, $matches) === 1
            ) {
                return isset($matches[1]) ? (int) $matches[1] : 0;
            }
        }
        throw new RuntimeException('operational-failure: Dockerfile image exposes no TCP port');
    }

    private function containerPort(string $name, int $port, string $root): int
    {
        $deadline = microtime(true) + (float) $this->launchTimeout;
        do {
            $result = $this->processRunner->run(
                ['docker', 'port', $name, $port . '/tcp'],
                $root,
                $this->launchTimeout,
            );
            $published = self::publishedPort($result->stdout);
            if ($result->exitCode === 0 && $published !== null) {
                return $published;
            }
            if (!$this->containerRunning($name, $root)) {
                throw $this->stoppedContainer($name, $root);
            }
            delay(0.05);
        } while (microtime(true) < $deadline);

        $logs = $this->processRunner->run(['docker', 'logs', $name], $root, $this->launchTimeout);
        throw new RuntimeException(
            'operational-failure: Docker did not publish the application port: '
            . trim($logs->stderr . "\n" . $logs->stdout),
        );
    }

    /** @param non-empty-list<string> $composeCommand */
    private function composePort(array $composeCommand, string $service, int $port, string $root): int
    {
        $deadline = microtime(true) + (float) $this->launchTimeout;
        do {
            $result = $this->processRunner->run(
                [...$composeCommand, 'port', $service, (string) $port],
                $root,
                $this->launchTimeout,
            );
            $published = self::publishedPort($result->stdout);
            if ($result->exitCode === 0 && $published !== null) {
                return $published;
            }
            delay(0.05);
        } while (microtime(true) < $deadline);
        throw new RuntimeException('operational-failure: Compose did not publish the application port');
    }

    private function requireStableContainer(string $name, string $root): void
    {
        delay(0.1);
        if (!$this->containerRunning($name, $root)) {
            throw $this->stoppedContainer($name, $root);
        }
    }

    private function containerRunning(string $name, string $root): bool
    {
        $state = $this->processRunner->run(
            ['docker', 'inspect', '--format', '{{.State.Running}} {{.State.ExitCode}}', $name],
            $root,
            $this->launchTimeout,
        );
        return $state->exitCode === 0 && str_starts_with(trim($state->stdout), 'true ');
    }

    private function stoppedContainer(string $name, string $root): RuntimeException
    {
        $logs = $this->processRunner->run(['docker', 'logs', $name], $root, $this->launchTimeout);
        return new RuntimeException(
            'operational-failure: Docker application container stopped during startup: '
            . trim($logs->stderr . "\n" . $logs->stdout),
        );
    }

    /** @psalm-pure */
    private static function publishedPort(string $output): ?int
    {
        if (preg_match('/:(\d+)\s*$/m', trim($output), $matches) !== 1) {
            return null;
        }
        return isset($matches[1]) ? (int) $matches[1] : null;
    }

    /** @param non-empty-list<string> $command */
    private function checked(array $command, string $root, int $timeout): ProcessResult
    {
        $result = $this->processRunner->run($command, $root, $timeout);
        if ($result->exitCode !== 0) {
            $detail = trim($result->stderr . "\n" . $result->stdout);
            throw new RuntimeException(
                'operational-failure: ' . implode(' ', $command) . ($detail === '' ? '' : ': ' . $detail),
            );
        }
        return $result;
    }

    /** @param non-empty-list<string> $command */
    private function built(array $command, string $root): void
    {
        $result = $this->processRunner->run($command, $root, $this->buildTimeout);
        if ($result->exitCode !== 0) {
            throw new StackBuildFailed(
                'operational-failure: ' . implode(' ', $command) . ': '
                . trim($result->stderr . "\n" . $result->stdout),
            );
        }
    }

    /**
     * The line of a Docker build log that names the error, bounded for the run report.
     *
     * @psalm-pure
     */
    private static function failureSummary(string $message): string
    {
        $summary = '';
        foreach (preg_split('/\R/', $message) ?: [] as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            if ($summary === '' || str_contains($line, 'ERROR')) {
                $summary = $line;
            }
        }

        return strlen($summary) > 300 ? substr($summary, 0, 300) . '…' : $summary;
    }

    /**
     * The newest PHP release line that still has every core function the repository calls: `mysql_*` and `ereg*`
     * were removed in PHP 7.0, `each()` and `create_function()` in PHP 8.0.
     */
    public static function selectPhpVersion(string $root): string
    {
        $constraint = self::composerPhpConstraint($root);
        if ($constraint !== null) {
            foreach (['8.4', '8.3', '8.2', '8.1', '8.0', '7.4', '5.6'] as $candidate) {
                try {
                    if (Semver::satisfies($candidate . '.0', $constraint)) {
                        return $candidate;
                    }
                } catch (Throwable) {
                    break;
                }
            }
        }

        $version = '8.3';
        $phpFiles = [];
        $definedFunctions = [];
        $files = new RecursiveIteratorIterator(
            new RecursiveCallbackFilterIterator(
                new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
                static fn(mixed $file): bool => !$file instanceof SplFileInfo || !$file->isDir()
                    || !in_array($file->getFilename(), ['vendor', 'node_modules', '.git'], true),
            ),
        );
        foreach ($files as $file) {
            if (!$file instanceof SplFileInfo
                || !$file->isFile() || strtolower($file->getExtension()) !== 'php' || $file->getSize() > 1_000_000) {
                continue;
            }
            $path = $file->getPathname();
            $phpFiles[] = $path;
            $code = file_get_contents($path);
            if (!is_string($code)) {
                continue;
            }

            foreach (self::definedFunctions($code) as $function) {
                $definedFunctions[$function] = true;
            }
        }

        foreach ($phpFiles as $path) {
            $code = file_get_contents($path);
            if (!is_string($code)) {
                continue;
            }
            $required = self::requiredPhpVersion($code, $definedFunctions);
            if ($required === '5.6') {
                return $required;
            }
            if ($required === '7.4') {
                $version = $required;
            }
        }

        return $version;
    }

    private static function composerPhpConstraint(string $root): ?string
    {
        $composer = $root . DIRECTORY_SEPARATOR . 'composer.json';
        if (!is_file($composer)) {
            return null;
        }
        $contents = file_get_contents($composer);
        if (!is_string($contents)) {
            return null;
        }
        try {
            /** @var mixed $decoded */
            $decoded = json_decode($contents, true, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }
        if (!is_array($decoded)) {
            return null;
        }
        $require = $decoded['require'] ?? null;
        if (!is_array($require)) {
            return null;
        }
        if (!isset($require['php']) || !is_string($require['php']) || $require['php'] === '') {
            return null;
        }
        return $require['php'];
    }

    /** @return list<lowercase-string> */
    private static function definedFunctions(string $code): array
    {
        try {
            $tokens = PhpToken::tokenize($code);
        } catch (Throwable) {
            return [];
        }

        $functions = [];
        $classScopes = [];
        $pendingClass = false;
        $braceDepth = 0;
        $previous = null;
        foreach ($tokens as $index => $token) {
            if (in_array($token->id, [T_CLASS, T_ENUM, T_INTERFACE, T_TRAIT], true)
                && $previous !== T_DOUBLE_COLON
            ) {
                $pendingClass = true;
            } elseif ($token->text === '{') {
                $braceDepth++;
                if ($pendingClass) {
                    $classScopes[$braceDepth] = true;
                    $pendingClass = false;
                }
            } elseif ($token->text === '}') {
                unset($classScopes[$braceDepth]);
                $braceDepth--;
            } elseif ($token->id === T_FUNCTION && $classScopes === []) {
                $next = $index + 1;
                while (isset($tokens[$next]) && ($tokens[$next]->isIgnorable() || $tokens[$next]->text === '&')) {
                    $next++;
                }
                if (isset($tokens[$next]) && $tokens[$next]->id === T_STRING) {
                    $functions[] = strtolower($tokens[$next]->text);
                }
            }

            if ($token->isIgnorable()) {
                continue;
            }
            $previous = $token->id;
        }

        return $functions;
    }

    /**
     * @param array<lowercase-string, true> $definedFunctions
     * @return '5.6'|'7.4'|null
     */
    private static function requiredPhpVersion(string $code, array $definedFunctions): ?string
    {
        try {
            $tokens = PhpToken::tokenize($code);
        } catch (Throwable) {
            return null;
        }
        $required = null;
        $previous = null;
        foreach ($tokens as $index => $token) {
            if ($token->isIgnorable()) {
                continue;
            }
            if ($token->id === T_STRING
                && !in_array(
                    $previous,
                    [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW],
                    true,
                )
            ) {
                $next = $index + 1;
                while (isset($tokens[$next]) && $tokens[$next]->isIgnorable()) {
                    $next++;
                }
                if (isset($tokens[$next]) && $tokens[$next]->text === '(') {
                    $name = strtolower($token->text);
                    if (!isset($definedFunctions[$name])
                        && (str_starts_with($name, 'mysql_')
                        || in_array(
                            $name,
                            ['ereg', 'eregi', 'ereg_replace', 'eregi_replace', 'split', 'spliti', 'sql_regcase'],
                            true,
                        ))
                    ) {
                        return '5.6';
                    }
                    if (!isset($definedFunctions[$name])
                        && in_array($name, ['each', 'create_function', 'money_format'], true)
                    ) {
                        $required = '7.4';
                    }
                }
            }
            $previous = $token->id;
        }

        return $required;
    }

    private static function composeManifest(string $root): ?string
    {
        foreach (['compose.yml', 'compose.yaml', 'docker-compose.yml', 'docker-compose.yaml'] as $name) {
            $path = $root . DIRECTORY_SEPARATOR . $name;
            if (is_file($path)) {
                return $path;
            }
        }
        return null;
    }

    /** @param array<string, mixed> $finding */
    private static function dockerfile(string $root, array $finding): ?string
    {
        $relative = is_string($finding['file'] ?? null) ? $finding['file'] : '';
        $directory = realpath(dirname($root . DIRECTORY_SEPARATOR . $relative));
        $rootPath = realpath($root);
        while ($rootPath !== false && $directory !== false && str_starts_with($directory, $rootPath)) {
            $candidate = $directory . DIRECTORY_SEPARATOR . 'Dockerfile';
            if (is_file($candidate)) {
                return $candidate;
            }
            if ($directory === $rootPath) {
                break;
            }
            $directory = dirname($directory);
        }
        return null;
    }

    /**
     * @param array<string, mixed> $finding
     * @param array<string, array<string, mixed>> $services
     */
    private static function composeService(string $root, array $finding, array $services): string
    {
        $file = realpath($root . DIRECTORY_SEPARATOR . (string) ($finding['file'] ?? ''));
        foreach ($services as $name => $service) {
            $context = is_array($service['build'] ?? null)
                && is_string($service['build']['context'] ?? null)
                ? realpath($service['build']['context'])
                : false;
            if ($file !== false && $context !== false && str_starts_with($file, $context . DIRECTORY_SEPARATOR)) {
                return $name;
            }
            /** @var list<array<string, mixed>> $volumes */
            $volumes = is_array($service['volumes'] ?? null)
                ? array_values(array_filter($service['volumes'], is_array(...)))
                : [];
            foreach ($volumes as $volume) {
                $source = is_string($volume['source'] ?? null)
                    ? realpath($volume['source'])
                    : false;
                if ($file !== false && $source !== false && str_starts_with($file, $source . DIRECTORY_SEPARATOR)) {
                    return $name;
                }
            }
        }
        foreach ($services as $name => $service) {
            if (self::composeTargetPort($service) !== null) {
                return $name;
            }
        }
        $first = array_key_first($services);
        if (!is_string($first)) {
            throw new RuntimeException('operational-failure: Compose has no selectable service');
        }
        return $first;
    }

    /**
     * @param array<string, mixed> $service
     * @psalm-pure
     */
    private static function composeTargetPort(array $service): ?int
    {
        /** @var list<array<string, mixed>> $ports */
        $ports = is_array($service['ports'] ?? null)
            ? array_values(array_filter($service['ports'], is_array(...)))
            : [];
        foreach ($ports as $port) {
            if (is_int($port['target'] ?? null)) {
                return $port['target'];
            }
        }
        $exposed = is_array($service['expose'] ?? null) ? $service['expose'] : [];
        $integerPorts = array_filter($exposed, is_int(...));
        if ($integerPorts !== []) {
            return array_values($integerPorts)[0];
        }
        foreach (array_filter($exposed, is_string(...)) as $port) {
            if (preg_match('/^\d+$/', $port) === 1) {
                return (int) $port;
            }
        }
        return null;
    }

    /** @psalm-pure */
    private static function phpRuntimeDockerfile(string $phpVersion): string
    {
        if ($phpVersion === '5.6') {
            return str_replace(
                ['__PHP_VERSION__', '__EXTENSIONS__'],
                [$phpVersion, 'mysql mysqli pdo_mysql'],
                <<<'DOCKERFILE'
FROM php:__PHP_VERSION__-apache
RUN docker-php-ext-install __EXTENSIONS__ \
    && printf 'short_open_tag=On\n' > /usr/local/etc/php/conf.d/psalm-online.ini \
    && a2enmod rewrite headers \
    && sed -ri 's!Listen 80!Listen 8080!g; s!<VirtualHost \*:80>!<VirtualHost *:8080>!g' \
        /etc/apache2/ports.conf /etc/apache2/sites-available/000-default.conf
EXPOSE 8080
DOCKERFILE,
            );
        }

        return str_replace('__PHP_VERSION__', $phpVersion, <<<'DOCKERFILE'
FROM php:__PHP_VERSION__-apache
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git unzip libcurl4-openssl-dev libfreetype6-dev libjpeg62-turbo-dev libonig-dev libpng-dev \
        libxml2-dev libzip-dev default-mysql-client \
    && docker-php-ext-configure gd --with-freetype --with-jpeg \
    && docker-php-ext-install curl gd mbstring mysqli pdo_mysql sockets xml zip \
    && a2enmod rewrite headers \
    && sed -ri 's!Listen 80!Listen 8080!g; s!<VirtualHost \*:80>!<VirtualHost *:8080>!g' \
        /etc/apache2/ports.conf /etc/apache2/sites-available/000-default.conf \
    && rm -rf /var/lib/apt/lists/*
COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer
EXPOSE 8080
DOCKERFILE);
    }
}
