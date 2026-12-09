<?php

declare(strict_types=1);

namespace Psalm\Tests\EndToEnd;

use Amp\Serialization\PassthroughSerializer;
use Amp\TimeoutCancellation;
use Closure;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Psalm\Internal\Online\AdjustableSemaphore;
use Psalm\Internal\Online\EvolutionStore;
use Psalm\Internal\Online\Fixer;
use Psalm\Internal\Online\HttpProbe;
use Psalm\Internal\Online\OnlineControl;
use Psalm\Internal\Online\Options;
use Psalm\Internal\Online\ProcessRunner;
use Psalm\Internal\Online\ProcessTimedOut;
use Psalm\Internal\Online\PublicReport;
use Psalm\Internal\Online\RepositoryManager;
use Psalm\Internal\Online\ResourceMonitor;
use Psalm\Internal\Online\RunDeadlineReached;
use Psalm\Internal\Online\RunInterrupted;
use Psalm\Internal\Online\RunRecorder;
use Psalm\Internal\Online\RunWindow;
use Psalm\Internal\Online\RunningStack;
use Psalm\Internal\Online\SatoriSynchronizer;
use Psalm\Internal\Online\Scanner;
use Psalm\Internal\Online\SonnetPlanner;
use Psalm\Internal\Online\StackLauncher;
use Psalm\Internal\Online\VerificationPriority;
use RuntimeException;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\Process\ExecutableFinder;

use function Amp\Ipc\connect;
use function Amp\Socket\listen;
use function Amp\async;
use function Amp\delay;
use function array_column;
use function array_fill;
use function array_filter;
use function array_keys;
use function array_map;
use function array_slice;
use function array_unique;
use function array_values;
use function bin2hex;
use function chmod;
use function count;
use function dirname;
use function explode;
use function file;
use function file_get_contents;
use function file_put_contents;
use function fileperms;
use function filesize;
use function function_exists;
use function getenv;
use function glob;
use function hash;
use function hash_file;
use function hrtime;
use function implode;
use function is_array;
use function is_file;
use function is_int;
use function is_string;
use function json_decode;
use function json_encode;
use function ksort;
use function microtime;
use function mkdir;
use function posix_kill;
use function random_bytes;
use function range;
use function sort;
use function str_contains;
use function str_repeat;
use function str_replace;
use function str_starts_with;
use function strlen;
use function strrpos;
use function substr;
use function substr_count;
use function sys_get_temp_dir;
use function trim;
use function usleep;

use const DIRECTORY_SEPARATOR;
use const FILE_IGNORE_NEW_LINES;
use const FILE_SKIP_EMPTY_LINES;
use const GLOB_ONLYDIR;
use const JSON_THROW_ON_ERROR;
use const PATH_SEPARATOR;
use const PHP_BINARY;
use const PHP_INT_MAX;
use const PHP_OS_FAMILY;
use const SIGINT;
use const SIGKILL;
use const SIGTERM;

final class PsalmOnlineEndToEndTest extends TestCase
{
    use PsalmRunnerTrait;

    public function testOnlineRunWindowClosesAdmissionAndCapsProcesses(): void
    {
        $clock = new class(1_000_000_000) {
            public function __construct(public int $now)
            {
            }

            /** @psalm-capabilities read-props */
            public function read(): int
            {
                return $this->now;
            }
        };
        $window = new RunWindow(60, 45, $clock->read(...));

        self::assertFalse($window->admissionClosed());
        self::assertFalse($window->expired());
        self::assertSame(30.0, $window->limitTimeout(30));

        $clock->now += 15_000_000_000;
        self::assertTrue($window->admissionClosed());
        self::assertFalse($window->expired());
        self::assertSame(45.0, $window->remainingSeconds());

        $clock->now += 45_000_000_000;
        self::assertTrue($window->expired());
        $cleanup = (new ProcessRunner($window))->run(
            [PHP_BINARY, '-r', 'echo "clean";'],
            __DIR__,
            5,
            ignoreRunDeadline: true,
        );
        self::assertSame('clean', $cleanup->stdout);

        $this->expectException(RunDeadlineReached::class);
        (new ProcessRunner($window))->run([PHP_BINARY, '-r', 'echo "late";'], __DIR__, 5);
    }

    public function testOnlineParsesAndValidatesRunWindowOptions(): void
    {
        $options = Options::parse([
            'psalm',
            'online',
            '--run-minutes=60',
            '--run-drain-minutes',
            '45',
            '--min-free-disk-gb=80',
            '--discovery-slices=7',
            '--limit=7',
        ]);
        self::assertSame(60, $options->runMinutes);
        self::assertSame(45, $options->runDrainMinutes);
        self::assertSame(2, $options->staticParallel);
        self::assertSame(10, $options->parallelDeterministic);
        self::assertSame(2, $options->parallelSonnet);
        self::assertSame(12, $options->parallelDocker);
        self::assertSame(24, $options->maxCheckouts);
        self::assertSame(80, $options->minFreeDiskGb);
        self::assertFalse($options->sonnetExplicitTargets);
        self::assertSame(7, $options->discoverySlices);

        $this->expectException(InvalidArgumentException::class);
        Options::parse(['psalm', 'online', '--run-minutes=45', '--run-drain-minutes=45']);
    }

    public function testOnlineValidatesParallelCapacity(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('--parallel-deterministic plus --parallel-sonnet');
        Options::parse([
            'psalm',
            'online',
            '--parallel-deterministic=10',
            '--parallel-sonnet=3',
            '--parallel-docker=12',
        ]);
    }

    public function testOnlineDrainsBeforeDiskReserveIsConsumed(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineDiskGuard-' . bin2hex(random_bytes(8));
        $source = $workspace . DIRECTORY_SEPARATOR . 'source';
        $output = $workspace . DIRECTORY_SEPARATOR . 'output';
        $filesystem = new Filesystem();
        $filesystem->mkdir($source);

        try {
            $process = self::newProcess(
                [
                    PHP_BINARY,
                    $this->psalm,
                    'online',
                    '--repo=' . $source,
                    '--out=' . $output,
                    '--static-only',
                    '--min-free-disk-gb=1000000',
                    '--no-progress',
                ],
                dirname($this->psalm),
                self::agentEnvVarsToUnset(),
            );
            $process->run();
            self::assertSame(1, $process->getExitCode(), $process->getErrorOutput());
            /** @var mixed $decoded */
            $decoded = json_decode($process->getOutput(), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($decoded);
            self::assertSame('resource-exhausted', $decoded['status'] ?? null);
            self::assertSame('run/low-disk-space', $decoded['outcome_reason_code'] ?? null);
            self::assertSame([], $decoded['repositories'] ?? null);
            self::assertSame([$source], $decoded['not_admitted_repositories'] ?? null);

            $runs = glob($output . '/runs/*');
            self::assertIsArray($runs);
            self::assertCount(1, $runs);
            $events = file_get_contents($runs[0] . '/events.ndjson');
            self::assertIsString($events);
            self::assertStringContainsString('"event":"run.resource_exhausted"', $events);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineDeduplicatesExactRepositoryTargets(): void
    {
        $options = Options::parse([
            'psalm',
            'online',
            '--repo=acme/app',
            '--repo=acme/app',
        ]);
        self::assertSame(['acme/app'], (new RepositoryManager(new ProcessRunner()))->targets($options));
    }

    public function testOnlineDiscoveryQueriesEveryTimeSlice(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineDiscovery-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $github = $workspace . '/gh';
        $calls = $workspace . '/calls';
        $response = json_encode([
            'items' => array_fill(0, 100, ['full_name' => 'acme/app']),
        ], JSON_THROW_ON_ERROR);
        $script = <<<'SH'
#!/bin/sh
printf '%s\n' "$*" >> '__CALLS__'
printf '%s\n' '__RESPONSE__'
SH;
        file_put_contents($github, str_replace(['__CALLS__', '__RESPONSE__'], [$calls, $response], $script));
        chmod($github, 0700);

        try {
            $options = Options::parse([
                'psalm',
                'online',
                '--since=7d',
                '--discovery-slices=3',
                '--limit=360',
            ]);
            $targets = (new RepositoryManager(
                new ProcessRunner(),
                github: $github,
                searchInterval: 0.0,
            ))->targets($options);

            self::assertSame(['acme/app'], $targets);
            $queries = file($calls, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            self::assertIsArray($queries);
            self::assertCount(6, $queries);
            self::assertCount(6, array_unique($queries));
            foreach ($queries as $query) {
                self::assertStringContainsString('per_page=100', $query);
            }
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineDashboardRendersStructuredRunEvents(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineDashboard-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $events = [
            ['event' => 'run.started', 'run_id' => 'online-test', 'recorded_at' => '2026-12-07T18:00:00Z'],
            [
                'event' => 'control.ready',
                'limits' => ['static' => 6, 'deterministic' => 10, 'sonnet' => 2, 'docker' => 12],
            ],
            [
                'event' => 'resources',
                'cpu' => 0.78,
                'memory' => 0.23,
                'disk' => 0.54,
                'disk_free_bytes' => 420 * 1_073_741_824,
                'disk_total_bytes' => 916 * 1_073_741_824,
                'disk_capacity_available' => true,
                'limits' => ['static' => 6, 'deterministic' => 10, 'sonnet' => 2, 'docker' => 12],
            ],
            ['event' => 'discovery.finished', 'target_count' => 100],
            ['event' => 'repository.admitted', 'repository' => 'acme/app', 'lane' => 'deterministic'],
            ['event' => 'repository.scan.finished', 'repository' => 'acme/app', 'finding_count' => 2],
            ['event' => 'repository.admitted', 'repository' => 'acme/empty', 'lane' => 'deterministic'],
            ['event' => 'repository.scan.finished', 'repository' => 'acme/empty', 'finding_count' => 0],
            [
                'event' => 'finding.original_verification.finished',
                'repository' => 'acme/app',
                'finding' => 'finding-1',
                'outcome' => 'exploited',
                'reason_code' => 'verify/exploited',
                'sink_reached' => true,
            ],
            [
                'event' => 'finding.verification.selected',
                'repository' => 'acme/app',
                'finding' => 'finding-1',
                'outcome' => 'exploited',
                'reason_code' => 'verify/exploited',
                'sink_reached' => true,
                'strategy' => 'deterministic',
            ],
            [
                'event' => 'finding.original_verification.finished',
                'repository' => 'other/app',
                'finding' => 'finding-1',
                'outcome' => 'not-reproduced',
                'reason_code' => 'verify/route-not-served',
                'sink_reached' => false,
            ],
            [
                'event' => 'finding.verification.selected',
                'repository' => 'other/app',
                'finding' => 'finding-1',
                'outcome' => 'not-reproduced',
                'reason_code' => 'verify/route-not-served',
                'sink_reached' => false,
                'strategy' => 'deterministic',
            ],
            [
                'event' => 'repository.verification.budget_exhausted',
                'repository' => 'acme/app',
                'attempts' => 8,
            ],
            [
                'event' => 'finding.original_verification.skipped',
                'repository' => 'acme/app',
                'finding' => 'finding-2',
                'reason_code' => 'verify/repository-attempt-budget-exhausted',
            ],
            [
                'event' => 'repository.verification.deferred',
                'repository' => 'acme/app',
                'reason_code' => 'verify/repository-attempt-budget-exhausted',
                'processed_candidates' => 8,
                'remaining_candidates' => 7,
                'candidate_artifact' => 'artifacts/candidates/acme.json',
            ],
            [
                'event' => 'diagnostic.recorded',
                'reason_code' => 'verify/failed',
            ],
            [
                'event' => 'repository.failed',
                'repository' => 'acme/broken',
            ],
            [
                'event' => 'run.progress_summary',
                'repositories_completed' => 1,
                'repositories_total' => 100,
                'repositories_active' => 1,
                'findings' => 2,
                'exploits' => 1,
                'proven_fixes' => 1,
                'failures' => 2,
                'repository_failures' => 1,
                'verification_failures' => 1,
            ],
        ];
        file_put_contents(
            $workspace . '/events.ndjson',
            implode("\n", array_map(static fn(array $event): string => json_encode($event, JSON_THROW_ON_ERROR), $events))
                . "\n",
        );

        try {
            $result = (new ProcessRunner())->run(
                [PHP_BINARY, dirname(__DIR__, 2) . '/bin/psalm-online-dashboard', '--once', $workspace],
                dirname(__DIR__, 2),
                10,
            );
            self::assertSame(0, $result->exitCode, $result->stderr);
            self::assertStringContainsString('PSALM ONLINE', $result->stdout);
            self::assertStringContainsString('Static analysis', $result->stdout);
            self::assertStringContainsString('Deterministic dynamic', $result->stdout);
            self::assertStringContainsString('Sonnet 5.5 dynamic', $result->stdout);
            self::assertStringContainsString('CPU 78%', $result->stdout);
            self::assertStringContainsString('RAM 23%', $result->stdout);
            self::assertStringContainsString('Disk 420G free', $result->stdout);
            self::assertStringContainsString('2 / 100', $result->stdout);
            self::assertMatchesRegularExpression('/▶ Static analysis.*6 workers/', $result->stdout);
            self::assertMatchesRegularExpression('/Static findings\s+2/', $result->stdout);
            self::assertMatchesRegularExpression('/Runtime exploits\s+1/', $result->stdout);
            self::assertMatchesRegularExpression('/Proven fixes\s+1/', $result->stdout);
            self::assertMatchesRegularExpression('/Operational v\/r\/t\s+2/', $result->stdout);
            self::assertStringContainsString('1 / 1 / 0', $result->stdout);
            self::assertStringContainsString('Where to improve', $result->stdout);
            self::assertStringContainsString('2 tested · 1 reached sink', $result->stdout);
            self::assertStringContainsString('exploited 1', $result->stdout);
            self::assertStringContainsString('route missed 1', $result->stdout);
            self::assertStringContainsString('budget skipped 8', $result->stdout);
            self::assertStringContainsString('verification budget exhausted after 8 attempts', $result->stdout);
            self::assertStringContainsString('deferred 7 candidates to the repository artifact', $result->stdout);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineDashboardKeepsLiveCountsAndReportsAFullDynamicLane(): void
    {
        $events = [
            [
                'event' => 'run.started',
                'run_id' => 'online-saturated',
                'recorded_at' => '2026-12-08T14:10:48Z',
                'configuration' => [
                    'static_parallel' => 12,
                    'parallel_deterministic' => 10,
                    'parallel_sonnet' => 2,
                    'parallel_docker' => 12,
                ],
            ],
            [
                'event' => 'control.ready',
                'limits' => ['static' => 12, 'deterministic' => 10, 'sonnet' => 2, 'docker' => 12],
            ],
            ['event' => 'discovery.finished', 'target_count' => 19_999],
        ];
        for ($index = 0; $index < 12; $index++) {
            $repository = 'acme/static-' . $index;
            $events[] = ['event' => 'repository.admitted', 'repository' => $repository, 'lane' => 'deterministic'];
            $events[] = ['event' => 'repository.materialize.started', 'repository' => $repository];
        }
        for ($index = 0; $index < 11; $index++) {
            $repository = 'acme/dynamic-' . $index;
            $events[] = ['event' => 'repository.admitted', 'repository' => $repository, 'lane' => 'deterministic'];
            $events[] = ['event' => 'repository.scan.finished', 'repository' => $repository, 'finding_count' => 1];
            if ($index < 10) {
                $events[] = [
                    'event' => 'repository.verification.started',
                    'repository' => $repository,
                    'lane' => 'deterministic',
                ];
            }
        }
        $events[] = [
            'event' => 'finding.started',
            'repository' => 'acme/dynamic-0',
            'family' => 'cross-site-scripting',
        ];
        $events[] = [
            'event' => 'finding.started',
            'repository' => 'acme/dynamic-0',
            'family' => 'cross-site-scripting',
        ];
        $events[] = [
            'event' => 'finding.verification.selected',
            'repository' => 'acme/dynamic-0',
            'finding' => 'live-exploit',
            'outcome' => 'exploited',
            'reason_code' => 'verify/exploited',
            'sink_reached' => true,
        ];
        $events[] = [
            'event' => 'run.progress_summary',
            'repositories_completed' => 0,
            'repositories_total' => 19_999,
            'findings' => 0,
            'exploits' => 0,
            'proven_fixes' => 0,
        ];

        $output = $this->renderOnlineDashboard($events);

        self::assertMatchesRegularExpression('/Runtime exploits\s+1/', $output);
        self::assertStringContainsString(
            'Bottleneck: deterministic verification is full with work queued; its capacity limits throughput.',
            $output,
        );
        self::assertStringContainsString('verifying acme/dynamic-0 · cross-site-scripting ×2', $output);
        self::assertSame(1, substr_count($output, 'verifying acme/dynamic-0 · cross-site-scripting'));
    }

    /**
     * @param list<array<array-key, mixed>> $events
     */
    private function renderOnlineDashboard(array $events): string
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineDashboard-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        file_put_contents(
            $workspace . '/events.ndjson',
            implode("\n", array_map(static fn(array $event): string => json_encode($event, JSON_THROW_ON_ERROR), $events))
                . "\n",
        );

        try {
            $result = (new ProcessRunner())->run(
                [PHP_BINARY, dirname(__DIR__, 2) . '/bin/psalm-online-dashboard', '--once', $workspace],
                dirname(__DIR__, 2),
                10,
            );
            self::assertSame(0, $result->exitCode, $result->stderr);
            return $result->stdout;
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineConcurrencyCanIncreaseAndDecreaseWithoutRevokingActiveWork(): void
    {
        $semaphore = new AdjustableSemaphore(1);
        $first = $semaphore->acquire();
        $secondFuture = async(static fn() => $semaphore->acquire());
        delay(0.01);
        self::assertFalse($secondFuture->isComplete());

        $semaphore->setLimit(2);
        $second = $secondFuture->await(new TimeoutCancellation(1.0));
        $semaphore->setLimit(1);
        $thirdFuture = async(static fn() => $semaphore->acquire());
        delay(0.01);
        self::assertFalse($thirdFuture->isComplete());

        $first->release();
        delay(0.01);
        self::assertFalse($thirdFuture->isComplete());
        $second->release();
        $third = $thirdFuture->await(new TimeoutCancellation(1.0));
        $third->release();
    }

    public function testOnlineInterruptReleasesCapacityWaiters(): void
    {
        $semaphore = new AdjustableSemaphore(1);
        $lock = $semaphore->acquire();
        $waiting = async(static fn() => $semaphore->acquire());
        delay(0.01);

        $semaphore->interrupt(SIGTERM);
        try {
            $waiting->await(new TimeoutCancellation(0.5));
            self::fail('The interrupted capacity waiter acquired a lock');
        } catch (RunInterrupted $e) {
            self::assertSame(SIGTERM, $e->signal);
        } finally {
            $lock->release();
        }

        $this->expectException(RunInterrupted::class);
        $semaphore->acquire();
    }

    public function testOnlineDeadlineReleasesCapacityWaiters(): void
    {
        $semaphore = new AdjustableSemaphore(1);
        $lock = $semaphore->acquire();
        $waiting = async(static fn() => $semaphore->acquire());
        delay(0.01);

        $semaphore->stopForDeadline();
        try {
            $waiting->await(new TimeoutCancellation(0.5));
            self::fail('The expired capacity waiter acquired a lock');
        } catch (RunDeadlineReached) {
        } finally {
            $lock->release();
        }

        $this->expectException(RunDeadlineReached::class);
        $semaphore->acquire();
    }

    public function testOnlineHtmlFixerEscapesOnlyHtmlTextContexts(): void
    {
        $finding = [
            'line' => 1,
            'issue_type' => 'TaintedHtml',
            'input' => ['expression' => "\$_GET['html']"],
            'static' => ['selected_text' => "\$_GET['html']"],
        ];
        $candidate = (new Fixer())->fix($finding, "<?php echo \$_GET['html'];\n");

        self::assertIsArray($candidate);
        self::assertSame('html-output-escape-v1', $candidate['operator']);
        self::assertStringContainsString(
            "htmlspecialchars((string) (\$_GET['html']), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')",
            $candidate['code'],
        );
        $finding['issue_type'] = 'TaintedHtmlAttribute';
        self::assertNull((new Fixer())->fix($finding, "<?php echo '<img src=' . \$_GET['html'] . '>';\n"));
    }

    public function testOnlineHtmlFixerParenthesizesCoalescingExpression(): void
    {
        $expression = "\$_POST['name'] ?? ''";
        $finding = [
            'line' => 1,
            'issue_type' => 'TaintedHtml',
            'input' => ['expression' => "\$_POST['name']"],
            'static' => ['selected_text' => '<?= ' . $expression . '?>'],
        ];
        $candidate = (new Fixer())->fix($finding, '<input value="<?= ' . $expression . '?>">' . "\n");

        self::assertIsArray($candidate);
        self::assertSame('html-output-escape-v1', $candidate['operator']);
        self::assertStringContainsString(
            "htmlspecialchars((string) (\$_POST['name'] ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')",
            $candidate['code'],
        );
    }

    public function testOnlineHtmlFixerHandlesShortEchoSelectionWithoutAClosingTag(): void
    {
        $expression = "\$_POST['email'] ?? ''";
        $finding = [
            'line' => 1,
            'issue_type' => 'TaintedHtml',
            'input' => ['expression' => "\$_POST['email']"],
            'static' => ['selected_text' => '<?= ' . $expression . ';'],
        ];
        $candidate = (new Fixer())->fix($finding, '<input value="<?= ' . $expression . ';?>">' . "\n");

        self::assertIsArray($candidate);
        self::assertSame(
            '<input value="<?= htmlspecialchars((string) (' . $expression
                . "), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');?>\">\n",
            $candidate['code'],
        );
    }

    public function testOnlineHtmlFixerEscapesTheExpressionInsideASelectedEchoStatement(): void
    {
        $expression = "\$_POST['WWW_ROOT']";
        $line = '<?php echo \'<script src="\'. ' . $expression . ' .\'/js/jquery.js"></script>\';' . "\n";
        $finding = [
            'line' => 1,
            'issue_type' => 'TaintedHtml',
            'input' => ['expression' => $expression],
            'static' => ['selected_text' => trim(substr($line, 6))],
        ];
        $candidate = (new Fixer())->fix($finding, $line);

        self::assertIsArray($candidate);
        self::assertStringContainsString(
            "htmlspecialchars((string) (\$_POST['WWW_ROOT']), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')",
            $candidate['code'],
        );
        self::assertStringNotContainsString('htmlspecialchars((string) (echo', $candidate['code']);
    }

    public function testOnlineHtmlFixerSplitsAnInterpolatedTraceVariable(): void
    {
        $line = '<?php echo "<p>Nombre: $nombre</p>";' . "\n";
        $finding = [
            'line' => 1,
            'issue_type' => 'TaintedHtml',
            'input' => ['expression' => '\$_GET["nombre"]'],
            'static' => ['selected_text' => trim(substr($line, 6))],
            'trace' => [['label' => '$nombre']],
        ];
        $candidate = (new Fixer())->fix($finding, $line);

        self::assertIsArray($candidate);
        self::assertSame(
            '<?php echo "<p>Nombre: " . htmlspecialchars((string) ($nombre), ENT_QUOTES | ENT_SUBSTITUTE, '
                . "'UTF-8') . \"</p>\";\n",
            $candidate['code'],
        );
    }

    public function testOnlineCachesRepositoryStackFailure(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineStackCache-'
            . bin2hex(random_bytes(8));
        $repository = $workspace . '/repository';
        $bin = $workspace . '/bin';
        $attempts = $workspace . '/docker-runs';
        $filesystem = new Filesystem();
        $filesystem->mkdir([$repository, $bin]);
        foreach (['one', 'two', 'three'] as $name) {
            file_put_contents($repository . '/' . $name . '.php', "<?php echo \$_GET['value'];\n");
        }
        $docker = <<<'SH'
#!/bin/sh
set -eu
case "${1:-}" in
  info)
    printf '%s\n' 'test-server'
    ;;
  network|rm|volume|image)
    ;;
  run)
    printf 'run\n' >> '__ATTEMPTS__'
    printf '%s\n' 'simulated repository stack failure' >&2
    exit 2
    ;;
  *)
    printf 'unexpected docker command: %s\n' "$*" >&2
    exit 3
    ;;
esac
SH;
        file_put_contents($bin . '/docker', str_replace('__ATTEMPTS__', $attempts, $docker));
        chmod($bin . '/docker', 0700);

        try {
            $path = getenv('PATH');
            self::assertIsString($path);
            $process = self::newProcess(
                [
                    PHP_BINARY,
                    $this->psalm,
                    'online',
                    '--repo=' . $repository,
                    '--out=' . $workspace . '/output',
                    '--no-fix',
                    '--no-progress',
                ],
                dirname($this->psalm),
                ['PATH' => $bin . ':' . $path, ...self::agentEnvVarsToUnset()],
            );
            $process->mustRun();

            $runs = glob($workspace . '/output/runs/*/run.json');
            self::assertIsArray($runs);
            self::assertCount(1, $runs);
            /** @var mixed $report */
            $report = json_decode((string) file_get_contents($runs[0]), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($report);
            $findings = $report['findings'] ?? null;
            self::assertIsArray($findings);
            self::assertCount(3, $findings);
            self::assertSame(1, $report['summary']['operational_failures'] ?? null);
            self::assertSame(1, $report['summary']['verification_failures'] ?? null);
            self::assertCount(2, array_filter(
                $findings,
                static fn(mixed $finding): bool => is_array($finding)
                    && ($finding['verification']['reason_code'] ?? null)
                        === 'verify/cached-repository-stack-failure',
            ));
            $dockerRuns = file($attempts, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            self::assertIsArray($dockerRuns);
            self::assertCount(1, $dockerRuns);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineControlChangesCapacityAndClosesSilentClients(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineControl-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $control = null;
        $client = null;
        $silent = null;

        try {
            $recorder = new RunRecorder($workspace . '/run');
            $semaphore = new AdjustableSemaphore(2);
            $control = OnlineControl::listen($recorder->directory, ['static' => $semaphore], $recorder);
            $socket = OnlineControl::socketPath($recorder->directory);
            $serializer = new PassthroughSerializer();
            $client = connect($socket, new TimeoutCancellation(1.0), $serializer, 4_096);
            $client->send(json_encode(['lane' => 'static', 'limit' => 5], JSON_THROW_ON_ERROR));
            $response = $client->receive(new TimeoutCancellation(1.0));
            self::assertIsString($response);
            self::assertSame(
                ['ok' => true, 'limits' => ['static' => 5]],
                json_decode($response, true, 8, JSON_THROW_ON_ERROR),
            );
            self::assertSame(5, $semaphore->limit());

            $silent = connect($socket, new TimeoutCancellation(1.0), $serializer, 4_096);
            delay(0.01);
            $control->close();
            self::assertNull($silent->receive(new TimeoutCancellation(1.0)));
            $events = (string) file_get_contents($recorder->directory . '/events.ndjson');
            self::assertStringContainsString('"event":"control.ready"', $events);
            self::assertStringContainsString('"event":"concurrency.changed"', $events);
        } finally {
            $client?->disconnect();
            $silent?->disconnect();
            $control?->close();
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineResourceSamplesParseLinuxHostMetrics(): void
    {
        self::assertSame(
            ['idle' => 60, 'total' => 150],
            ResourceMonitor::cpuTimes("cpu  10 20 30 40 20 10 10 10\ncpu0 1 2 3 4 5\n"),
        );
        self::assertSame(
            0.75,
            ResourceMonitor::memoryUsage("MemTotal:       1000 kB\nMemAvailable:    250 kB\n"),
        );
        self::assertNull(ResourceMonitor::cpuTimes('cpu incomplete'));
        self::assertNull(ResourceMonitor::memoryUsage('MemTotal: 0 kB'));
        self::assertSame(0.75, ResourceMonitor::diskUsage(1_000.0, 250.0));
        self::assertNull(ResourceMonitor::diskUsage(0.0, 0.0));

        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineResources-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        try {
            $recorder = new RunRecorder($workspace . '/run');
            $limits = static fn(): array => [];
            self::assertTrue((new ResourceMonitor($recorder, $limits, $workspace, 1))->hasDiskCapacity());
            self::assertFalse(
                (new ResourceMonitor($recorder, $limits, $workspace, PHP_INT_MAX))->hasDiskCapacity(),
            );
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineEvolutionPromotesOnlyRuntimeProvenRecipesAcrossRuns(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineEvolution-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);

        try {
            $recorder = new RunRecorder($workspace . '/run');
            $store = new EvolutionStore($workspace . '/output', $recorder);
            $store->observe([
                'issue_type' => 'TaintedInclude',
                'family' => 'local-file-inclusion',
                'input' => ['method' => 'GET', 'superglobal' => 'GET'],
                'verification' => ['exploited' => false],
                'fix' => ['proven' => false],
            ]);
            $store->observe([
                'fingerprint' => 'proven',
                'issue_type' => 'TaintedShell',
                'family' => 'os-command-execution',
                'input' => ['method' => 'POST', 'superglobal' => 'POST'],
                'verification' => ['exploited' => true, 'attack_attempts' => 2],
                'fix' => ['proven' => true, 'operator' => 'escapeshellarg'],
            ]);

            $reloaded = new EvolutionStore($workspace . '/output', $recorder);
            $ranked = $reloaded->prioritize([
                [
                    'fingerprint' => 'unseen',
                    'issue_type' => 'TaintedInclude',
                    'family' => 'local-file-inclusion',
                    'input' => ['method' => 'GET', 'superglobal' => 'GET'],
                ],
                [
                    'fingerprint' => 'learned',
                    'issue_type' => 'TaintedShell',
                    'family' => 'os-command-execution',
                    'input' => ['method' => 'POST', 'superglobal' => 'POST'],
                ],
            ]);

            self::assertSame(['learned', 'unseen'], array_column($ranked, 'fingerprint'));
            self::assertSame(11, $ranked[0]['evolution']['score'] ?? null);
            self::assertArrayNotHasKey('evolution', $ranked[1]);
            $state = json_decode(
                (string) file_get_contents($workspace . '/output/state/evolution.json'),
                true,
                512,
                JSON_THROW_ON_ERROR,
            );
            self::assertIsArray($state);
            self::assertSame('psalm-online/evolution/v1', $state['schema'] ?? null);
            if (!is_array($state['recipes'] ?? null)) {
                self::fail('Evolution state must contain recipes');
            }
            self::assertCount(1, $state['recipes']);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlinePrioritizesHighImpactVerificationFamilies(): void
    {
        $score = static fn(string $type): int => VerificationPriority::score([['issue_type' => $type]]);

        self::assertGreaterThan($score('TaintedHtml'), $score('TaintedFile'));
        self::assertGreaterThan($score('TaintedFile'), $score('TaintedSql'));
        self::assertGreaterThan($score('TaintedSql'), $score('TaintedUnserialize'));
        self::assertGreaterThan($score('TaintedUnserialize'), $score('TaintedEval'));

        $prioritized = VerificationPriority::prioritize([
            ['issue_type' => 'TaintedHtml'],
            ['issue_type' => 'TaintedEval'],
            ['issue_type' => 'TaintedSql', 'evolution' => ['score' => 1]],
        ]);
        self::assertSame(
            ['TaintedSql', 'TaintedEval', 'TaintedHtml'],
            array_column($prioritized, 'issue_type'),
        );

        $prioritized = VerificationPriority::prioritize([
            [
                'issue_type' => 'TaintedSql',
                'file' => 'src/Controller.php',
                'input' => ['endpoint_file' => 'src/Controller.php'],
            ],
            [
                'issue_type' => 'TaintedSql',
                'file' => 'tests/Fixture.php',
                'input' => ['endpoint_file' => 'tests/Fixture.php'],
            ],
            [
                'issue_type' => 'TaintedSql',
                'file' => 'public/index.php',
                'input' => ['endpoint_file' => 'public/index.php'],
            ],
            [
                'issue_type' => 'TaintedSql',
                'file' => 'admin.php',
                'input' => ['endpoint_file' => 'admin.php'],
            ],
        ]);
        self::assertSame(
            ['public/index.php', 'admin.php', 'src/Controller.php', 'tests/Fixture.php'],
            array_column($prioritized, 'file'),
        );

        $prioritized = VerificationPriority::prioritize([
            [
                'issue_type' => 'TaintedSSRF',
                'family' => 'server-side-request-forgery',
                'fingerprint' => 'ssrf-1',
            ],
            [
                'issue_type' => 'TaintedSSRF',
                'family' => 'server-side-request-forgery',
                'fingerprint' => 'ssrf-2',
            ],
            ['issue_type' => 'TaintedFile', 'family' => 'path-traversal', 'fingerprint' => 'file-1'],
            ['issue_type' => 'TaintedHtml', 'family' => 'cross-site-scripting', 'fingerprint' => 'html-1'],
            [
                'issue_type' => 'TaintedHtmlAttribute',
                'family' => 'cross-site-scripting',
                'fingerprint' => 'attribute-1',
            ],
            [
                'issue_type' => 'TaintedUrlScheme',
                'family' => 'cross-site-scripting',
                'fingerprint' => 'url-1',
            ],
        ]);
        self::assertSame(
            ['ssrf-1', 'file-1', 'url-1', 'ssrf-2', 'attribute-1', 'html-1'],
            array_column($prioritized, 'fingerprint'),
        );

        $prioritized = VerificationPriority::prioritize([
            [
                'issue_type' => 'TaintedHtml',
                'family' => 'cross-site-scripting',
                'fingerprint' => 'supported-1',
                'verification_supported' => true,
            ],
            [
                'issue_type' => 'TaintedHtml',
                'family' => 'cross-site-scripting',
                'fingerprint' => 'supported-2',
                'verification_supported' => true,
            ],
            ...array_map(
                static fn(int $index): array => [
                    'issue_type' => 'TaintedEval',
                    'family' => 'unsupported-' . $index,
                    'fingerprint' => 'unsupported-' . $index,
                    'verification_supported' => false,
                ],
                range(1, 9),
            ),
        ]);
        self::assertSame(
            ['supported-1', 'supported-2'],
            array_slice(array_column($prioritized, 'fingerprint'), 0, 2),
        );
    }

    public function testOnlineSelectsAPhpRuntimeCompatibleWithComposer(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlinePhpVersion-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);

        try {
            file_put_contents($workspace . '/composer.json', '{"require":{"php":">=8.4"}}');
            self::assertSame('8.4', StackLauncher::selectPhpVersion($workspace));

            file_put_contents($workspace . '/composer.json', '{"require":{"php":"^8.1 <8.4"}}');
            self::assertSame('8.3', StackLauncher::selectPhpVersion($workspace));

            file_put_contents($workspace . '/composer.json', '{"require":{"php":"^7.4"}}');
            self::assertSame('7.4', StackLauncher::selectPhpVersion($workspace));
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testSonnetPlannerOnlyAppliesBoundedRequestHints(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineSonnet-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $claude = $workspace . '/claude';
        $claudeScript = <<<'SH'
#!/bin/sh
cat > '__PROMPT__'
printf '%s\n' '{"result":"{\"fingerprints\":[\"second\",\"first\"],\"plans\":[{\"fingerprint\":\"second\",\"method\":\"GET\",\"path\":\"/api/fetch\",\"entry\":{\"kind\":\"body\",\"name\":\"target\"},\"siblings\":{\"mode\":\"raw\"}},{\"fingerprint\":\"first\",\"method\":\"GET\",\"path\":\"/../escape\",\"entry\":{\"kind\":\"query\",\"name\":\"url\"}}]}"}'
SH;
        file_put_contents($claude, str_replace('__PROMPT__', $workspace . '/prompt.json', $claudeScript));
        chmod($claude, 0700);

        try {
            $recorder = new RunRecorder($workspace . '/run');
            $planned = (new SonnetPlanner(
                new ProcessRunner(null, $recorder),
                'test-sonnet',
                5,
                $recorder,
                $claude,
            ))->plan('acme/app', [
                ['fingerprint' => 'first', 'family' => 'server-side-request-forgery', 'input' => ['key' => 'url']],
                [
                    'fingerprint' => 'second',
                    'family' => 'server-side-request-forgery',
                    'input' => ['key' => 'uri', 'companion_parameters' => ['password' => 'private-literal']],
                ],
            ], $workspace . '/plan.json');

            self::assertSame(['second', 'first'], array_column($planned, 'fingerprint'));
            self::assertSame([
                'method' => 'POST',
                'request_path' => '/api/fetch',
                'key' => 'target',
            ], $planned[0]['sonnet_input'] ?? null);
            self::assertArrayNotHasKey('sonnet_input', $planned[1]);
            self::assertFileExists($workspace . '/plan.json');
            $prompt = (string) file_get_contents($workspace . '/prompt.json');
            self::assertStringNotContainsString('private-literal', $prompt);
            self::assertStringContainsString('companion_parameter_names', $prompt);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineRunsOnlyTheConfiguredNumberOfStaticScansConcurrently(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineParallel-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $state = $workspace . '/state.json';
        file_put_contents($state, '{"active":0,"maximum":0}');
        $fakePsalm = $workspace . '/psalm';
        $script = <<<'PHP'
<?php
$statePath = '__STATE__';
$update = static function (int $change) use ($statePath): void {
    $handle = fopen($statePath, 'c+');
    flock($handle, LOCK_EX);
    $contents = stream_get_contents($handle);
    $state = json_decode($contents === '' ? '{}' : $contents, true);
    $state['active'] = ($state['active'] ?? 0) + $change;
    $state['maximum'] = max($state['maximum'] ?? 0, $state['active']);
    ftruncate($handle, 0);
    rewind($handle);
    fwrite($handle, json_encode($state));
    fflush($handle);
    flock($handle, LOCK_UN);
    fclose($handle);
};
$update(1);
usleep(250000);
$update(-1);
foreach ($argv as $argument) {
    if (str_starts_with($argument, '--report=')) {
        file_put_contents(substr($argument, strlen('--report=')), '[]');
    }
}
PHP;
        file_put_contents($fakePsalm, str_replace('__STATE__', $state, $script));
        $wrapper = $workspace . '/run.php';
        file_put_contents($wrapper, <<<'PHP'
<?php
require $argv[1];
exit(Psalm\Internal\Cli\Online::run(array_slice($argv, 2)));
PHP);
        $repositories = [];
        for ($index = 0; $index < 12; $index++) {
            $repository = $workspace . '/repository-' . $index;
            $filesystem->mkdir($repository);
            file_put_contents($repository . '/index.php', "<?php\n");
            $repositories[] = $repository;
        }
        $process = null;

        try {
            $command = [
                PHP_BINARY,
                $wrapper,
                dirname($this->psalm) . '/vendor/autoload.php',
                $fakePsalm,
                'online',
                '--static-only',
                '--static-parallel=2',
                '--parallel-deterministic=10',
                '--parallel-sonnet=2',
                '--parallel-docker=12',
                '--sonnet-explicit-targets',
                '--max-checkouts=12',
                '--no-progress',
                '--out=' . $workspace . '/output',
            ];
            foreach ($repositories as $repository) {
                $command[] = '--repo=' . $repository;
            }
            $process = self::newProcess($command, $workspace, self::agentEnvVarsToUnset());
            $process->run();
            self::assertSame(0, $process->getExitCode(), $process->getErrorOutput());

            /** @var mixed $counts */
            $counts = json_decode((string) file_get_contents($state), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($counts);
            self::assertSame(2, $counts['maximum'] ?? null);
            self::assertSame(0, $counts['active'] ?? null);
            $reports = glob($workspace . '/output/runs/*/run.json');
            self::assertIsArray($reports);
            self::assertCount(1, $reports);
            /** @var mixed $report */
            $report = json_decode((string) file_get_contents($reports[0]), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($report);
            $runs = $report['repository_runs'] ?? null;
            self::assertIsArray($runs);
            self::assertCount(10, array_filter($runs, static fn(mixed $run): bool => is_array($run)
                && ($run['lane'] ?? null) === 'deterministic'));
            self::assertCount(2, array_filter($runs, static fn(mixed $run): bool => is_array($run)
                && ($run['lane'] ?? null) === 'sonnet'));
        } finally {
            if ($process?->isRunning()) {
                $process->stop(5, SIGTERM);
            }
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineReleasesScannedCheckoutsBeforeQueuedVerification(): void
    {
        $fixture = __DIR__ . '/../fixtures/PsalmOnlineStacks/traced-html-composer-failure';
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlinePipeline-' . bin2hex(random_bytes(8));
        $output = $workspace . '/output';
        $filesystem = new Filesystem();
        $repositories = [];
        for ($index = 0; $index < 3; $index++) {
            $repository = $workspace . '/repository-' . $index;
            $filesystem->mirror($fixture, $repository);
            $repositories[] = $repository;
        }

        try {
            $command = [
                PHP_BINARY,
                $this->psalm,
                'online',
                '--out=' . $output,
                '--no-fix',
                '--no-progress',
                '--static-parallel=1',
                '--parallel-deterministic=1',
                '--parallel-sonnet=0',
                '--parallel-docker=1',
                '--max-checkouts=2',
            ];
            foreach ($repositories as $repository) {
                $command[] = '--repo=' . $repository;
            }
            $process = self::newProcess($command, dirname($this->psalm), self::agentEnvVarsToUnset());
            $process->setTimeout(600);
            $process->mustRun();

            $runs = glob($output . '/runs/*');
            self::assertIsArray($runs);
            self::assertCount(1, $runs);
            $events = file($runs[0] . '/events.ndjson', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            self::assertIsArray($events);
            /** @var array<string, array<string, int>> $sequences */
            $sequences = [];
            foreach ($events as $line) {
                /** @var mixed $event */
                $event = json_decode($line, true, 64, JSON_THROW_ON_ERROR);
                if (!is_array($event)
                    || !is_string($event['event'] ?? null)
                    || !is_string($event['repository'] ?? null)
                    || !is_int($event['sequence'] ?? null)
                ) {
                    continue;
                }
                $sequences[$event['event']][$event['repository']] ??= $event['sequence'];
            }
            self::assertLessThan(
                $sequences['repository.verification.finished'][$repositories[0]],
                $sequences['repository.scan.finished'][$repositories[2]],
            );
            foreach ($repositories as $repository) {
                self::assertLessThan(
                    $sequences['repository.verification.started'][$repository],
                    $sequences['repository.checkout_removed'][$repository],
                );
                self::assertArrayHasKey($repository, $sequences['repository.rematerialize.finished']);
            }
            $candidates = glob($runs[0] . '/artifacts/candidates/*.json');
            self::assertIsArray($candidates);
            self::assertCount(3, $candidates);
            $retained = glob($runs[0] . '/checkouts/*');
            self::assertIsArray($retained);
            self::assertSame([], $retained);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineDeadlineKillsTheRunningProcess(): void
    {
        $clock = new class {
            private int $now = 0;

            /** @psalm-capabilities read-props|write-this-props */
            public function read(): int
            {
                $current = $this->now;
                $this->now = $this->now === 0 ? 1_999_000_000 : 2_000_000_000;
                return $current;
            }
        };
        $window = new RunWindow(2, 1, $clock->read(...));

        $this->expectException(RunDeadlineReached::class);
        (new ProcessRunner($window))->run([PHP_BINARY, '-r', 'usleep(100000);'], __DIR__, 5);
    }

    public function testOnlineRecordsOneTerminalEventForATimedOutProcess(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineTimeout-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        try {
            $recorder = new RunRecorder($workspace . '/run');
            try {
                (new ProcessRunner(null, $recorder))->run(
                    [PHP_BINARY, '-r', 'usleep(1500000);'],
                    $workspace,
                    1,
                );
                self::fail('The process should have timed out');
            } catch (RuntimeException $e) {
                self::assertInstanceOf(ProcessTimedOut::class, $e);
                self::assertStringContainsString('timed out', $e->getMessage());
            }
            $events = array_values(array_filter(explode(
                "\n",
                trim((string) file_get_contents($workspace . '/run/events.ndjson')),
            )));
            $finished = array_filter($events, static fn(string $event): bool => str_contains(
                $event,
                '"event":"process.finished"',
            ));
            self::assertCount(1, $finished);
            self::assertStringContainsString('"outcome":"timed-out"', array_values($finished)[0]);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testInterruptedRunnerRejectsNewWorkButAllowsCleanup(): void
    {
        $runner = new ProcessRunner();
        $runner->stopAll(SIGTERM);
        try {
            $runner->run([PHP_BINARY, '-r', 'echo "late";'], __DIR__, 5);
            self::fail('Interrupted runners must reject new work');
        } catch (RunInterrupted $e) {
            self::assertSame(SIGTERM, $e->signal);
        }
        $cleanup = $runner->run(
            [PHP_BINARY, '-r', 'echo "cleanup";'],
            __DIR__,
            5,
            ignoreRunDeadline: true,
        );
        self::assertSame('cleanup', $cleanup->stdout);
    }

    public function testDeadlineRunnerRejectsNewWorkButAllowsCleanup(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineDeadline-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        try {
            $recorder = new RunRecorder($workspace . '/run');
            $runner = new ProcessRunner(null, $recorder);
            $running = async(static fn() => $runner->run(
                [PHP_BINARY, '-r', 'usleep(30000000);'],
                __DIR__,
                60,
            ));
            delay(0.05);
            $runner->stopForDeadline();
            try {
                $running->await(new TimeoutCancellation(2));
                self::fail('The running process survived the deadline');
            } catch (RunDeadlineReached) {
            }
            $events = file_get_contents($workspace . '/run/events.ndjson');
            self::assertIsString($events);
            self::assertStringContainsString('"outcome":"deadline-reached"', $events);
            self::assertStringContainsString('"reason_code":"run/deadline-reached"', $events);
            try {
                $runner->run([PHP_BINARY, '-r', 'echo "late";'], __DIR__, 5);
                self::fail('Expired runners must reject new work');
            } catch (RunDeadlineReached) {
            }
            $cleanup = $runner->run(
                [PHP_BINARY, '-r', 'echo "cleanup";'],
                __DIR__,
                5,
                ignoreRunDeadline: true,
            );
            self::assertSame('cleanup', $cleanup->stdout);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testDeadlineCancelsHangingHttpResponse(): void
    {
        $server = listen('127.0.0.1:0');
        $runner = new ProcessRunner();
        $response = async(static fn() => HttpProbe::exchange(
            (string) $server->getAddress(),
            "GET / HTTP/1.0\r\nConnection: close\r\n\r\n",
            30,
            $runner->cancellation(),
        ));
        $peer = $server->accept(new TimeoutCancellation(1));
        self::assertNotNull($peer);
        try {
            delay(0.05);
            $started = microtime(true);
            $runner->stopForDeadline();
            try {
                $response->await(new TimeoutCancellation(1));
                self::fail('The hanging HTTP response survived the run deadline');
            } catch (RunDeadlineReached) {
            }
            self::assertLessThan(0.5, microtime(true) - $started);
        } finally {
            $peer->close();
            $server->close();
        }
    }

    public function testOnlineStackRetriesCleanupThatCouldNotStartDuringInterruption(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineCleanup-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $attempts = $workspace . DIRECTORY_SEPARATOR . 'attempts';
        $cleanup = $workspace . DIRECTORY_SEPARATOR . 'cleanup.php';
        file_put_contents($cleanup, <<<'PHP'
        <?php
        $attempts = $argv[1];
        $count = is_file($attempts) ? (int) file_get_contents($attempts) : 0;
        file_put_contents($attempts, (string) ($count + 1));
        exit($count === 0 ? 2 : 0);
        PHP);

        try {
            $stack = new RunningStack(
                new ProcessRunner(),
                8080,
                '',
                [],
                [[PHP_BINARY, $cleanup, $attempts]],
                5,
            );
            $stack->stop();
            self::assertFalse($stack->isStopped());
            $stack->stop();
            self::assertTrue($stack->isStopped());
            $stack->stop();
            self::assertSame('2', file_get_contents($attempts));
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineStackBoundsCleanupAfterDeadline(): void
    {
        $runner = new ProcessRunner();
        $runner->stopForDeadline();
        $first = new RunningStack(
            $runner,
            8080,
            '',
            [],
            [[PHP_BINARY, '-r', 'usleep(30000000);']],
            60,
            cleanupTimeout: 1,
        );
        $second = new RunningStack(
            $runner,
            8081,
            '',
            [],
            [[PHP_BINARY, '-r', 'usleep(30000000);']],
            60,
            cleanupTimeout: 1,
        );

        $started = microtime(true);
        $deadline = hrtime(true) + 1_000_000_000;
        $first->stop($deadline);
        $second->stop($deadline);

        self::assertLessThan(2.0, microtime(true) - $started);
        self::assertFalse($first->isStopped());
        self::assertFalse($second->isStopped());

        $retryStarted = microtime(true);
        $first->stop();
        self::assertLessThan(0.1, microtime(true) - $retryStarted);
    }

    public function testOnlineStackRetriesCleanupWithANewCoordinatorDeadline(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineCleanup-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $attempts = $workspace . DIRECTORY_SEPARATOR . 'attempts';
        $cleanup = $workspace . DIRECTORY_SEPARATOR . 'cleanup.php';
        file_put_contents($cleanup, <<<'PHP'
        <?php
        $attempts = $argv[1];
        $count = is_file($attempts) ? (int) file_get_contents($attempts) : 0;
        file_put_contents($attempts, (string) ($count + 1));
        if ($count === 0) {
            usleep(3000000);
        }
        PHP);

        try {
            $stack = new RunningStack(
                new ProcessRunner(),
                8080,
                '',
                [],
                [[PHP_BINARY, $cleanup, $attempts]],
                5,
            );
            $stack->stop(hrtime(true) + 1_000_000_000);
            self::assertFalse($stack->isStopped());

            $stack->stop(hrtime(true) + 1_000_000_000);
            self::assertTrue($stack->isStopped());
            self::assertSame('2', file_get_contents($attempts));
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineBoundsAndRecordsProcessOutput(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnline-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $script = $workspace . DIRECTORY_SEPARATOR . 'output.php';
        file_put_contents($script, <<<'PHP'
        <?php
        for ($i = 0; $i < 4_200; $i++) {
            fwrite(STDOUT, str_repeat('o', 1_000));
            fwrite(STDERR, str_repeat('e', 1_000));
        }
        PHP);

        try {
            $recorder = new RunRecorder($workspace . DIRECTORY_SEPARATOR . 'run');
            $result = (new ProcessRunner(null, $recorder))->run(
                [PHP_BINARY, $script],
                $workspace,
                30,
                ['PSALM_ONLINE_TEST_SECRET' => 'must-not-be-recorded'],
            );

            self::assertSame(4_200_000, $result->stdoutBytes);
            self::assertSame(4_200_000, $result->stderrBytes);
            self::assertSame(4_000_000, strlen($result->stdout));
            self::assertSame(4_000_000, strlen($result->stderr));
            self::assertTrue($result->stdoutTruncated);
            self::assertTrue($result->stderrTruncated);
            self::assertSame(hash('sha256', str_repeat('o', 4_200_000)), $result->stdoutSha256);
            self::assertSame(hash('sha256', str_repeat('e', 4_200_000)), $result->stderrSha256);
            self::assertIsString($result->stdoutLog);
            self::assertIsString($result->stderrLog);
            self::assertSame(4_000_000, filesize($workspace . '/run/' . $result->stdoutLog));
            self::assertSame(4_000_000, filesize($workspace . '/run/' . $result->stderrLog));
            $events = file_get_contents($workspace . '/run/events.ndjson');
            self::assertIsString($events);
            self::assertStringContainsString('"event":"process.started"', $events);
            self::assertStringContainsString('"event":"process.finished"', $events);
            self::assertStringContainsString('PSALM_ONLINE_TEST_SECRET', $events);
            self::assertStringNotContainsString('must-not-be-recorded', $events);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineInterruptDoesNotWaitForInheritedProcessPipes(): void
    {
        if (PHP_OS_FAMILY === 'Windows') {
            self::markTestSkipped('The inherited-pipe process uses a POSIX shell');
        }
        $runner = new ProcessRunner();
        $running = async(static fn() => $runner->run(
            ['/bin/sh', '-c', 'trap "" HUP; (trap "" HUP; sleep 2) & wait'],
            __DIR__,
            10,
        ));
        delay(0.05);
        $started = microtime(true);
        $runner->stopAll(SIGINT);

        try {
            $running->await(new TimeoutCancellation(1.0));
            self::fail('The interrupted process completed normally');
        } catch (RunInterrupted $error) {
            self::assertSame(SIGINT, $error->signal);
        }
        self::assertLessThan(0.5, microtime(true) - $started);
    }

    public function testOnlineRetriesFailedRepositoryClone(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineClone-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace . '/checkouts');
        $git = $workspace . '/git';
        $attempts = $workspace . '/attempts';
        $script = <<<'SH'
#!/bin/sh
set -eu
count=0
if [ -f '__ATTEMPTS__' ]; then count=$(cat '__ATTEMPTS__'); fi
count=$((count + 1))
printf '%s' "$count" > '__ATTEMPTS__'
if [ "$count" -eq 1 ]; then
    echo 'transient clone failure' >&2
    exit 128
fi
destination=
for argument in "$@"; do destination=$argument; done
mkdir -p "$destination"
SH;
        file_put_contents($git, str_replace('__ATTEMPTS__', $attempts, $script));
        chmod($git, 0700);

        try {
            $checkout = (new RepositoryManager(new ProcessRunner(), $git))->materialize(
                'acme/repository',
                $workspace . '/checkouts',
                $workspace . '/output',
            );

            self::assertDirectoryExists($checkout);
            self::assertSame('2', file_get_contents($attempts));
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineRematerializesTheExactScannedRevision(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineRevision-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace . '/checkouts');
        $git = $workspace . '/git';
        $log = $workspace . '/git.log';
        $newRevision = str_repeat('b', 40);
        $scannedRevision = str_repeat('a', 40);
        $script = <<<'PHP'
#!/usr/bin/env php
<?php
file_put_contents('__LOG__', implode(' ', array_slice($argv, 1)) . "\n", FILE_APPEND);
$command = $argv[1] ?? '';
if ($command === 'clone') {
    $destination = $argv[count($argv) - 1];
    mkdir($destination . '/.git', 0700, true);
    file_put_contents($destination . '/.revision', '__NEW_REVISION__');
    exit(0);
}
if ($command === 'rev-parse') {
    echo file_get_contents(getcwd() . '/.revision');
    exit(0);
}
if ($command === 'fetch') {
    exit(0);
}
if ($command === 'checkout') {
    file_put_contents(getcwd() . '/.revision', $argv[3]);
    exit(0);
}
exit(2);
PHP;
        file_put_contents($git, str_replace(
            ['__LOG__', '__NEW_REVISION__'],
            [$log, $newRevision],
            $script,
        ));
        chmod($git, 0700);

        try {
            $manager = new RepositoryManager(new ProcessRunner(), $git);
            $checkout = $manager->materializeRevision(
                'acme/repository',
                $workspace . '/checkouts',
                $workspace . '/output',
                $scannedRevision,
            );

            self::assertSame($scannedRevision, $manager->revision($checkout));
            $commands = (string) file_get_contents($log);
            self::assertStringContainsString('fetch --depth 1 origin ' . $scannedRevision, $commands);
            self::assertStringContainsString('checkout --detach ' . $scannedRevision, $commands);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineDiagnosticsPreserveMessageHeadAndTail(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineDiagnostic-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);

        try {
            $recorder = new RunRecorder($workspace);
            $diagnostic = $recorder->diagnostic(
                new RuntimeException('message-head-' . str_repeat('x', 5_000) . '-message-tail'),
                'test/failure',
            );
            /** @var mixed $detail */
            $detail = json_decode(
                (string) file_get_contents($workspace . '/' . $diagnostic['artifact']),
                true,
                512,
                JSON_THROW_ON_ERROR,
            );
            self::assertIsArray($detail);
            $message = $detail['exceptions'][0]['message'] ?? null;
            self::assertIsString($message);
            self::assertStringStartsWith('message-head-', $message);
            self::assertStringContainsString('… [truncated] …', $message);
            self::assertStringEndsWith('-message-tail', $message);
            self::assertLessThanOrEqual(4_000, strlen($message));
            self::assertStringEndsWith('-message-tail', $diagnostic['message']);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineInterruptedCheckpointIncludesPersistedFindings(): void
    {
        if (!function_exists('pcntl_signal')) {
            self::markTestSkipped('pcntl is required to verify interrupted checkpoints');
        }

        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineInterrupt-' . bin2hex(random_bytes(8));
        $repository = $workspace . '/repository';
        $filesystem = new Filesystem();
        $filesystem->mkdir($repository);
        $process = null;

        try {
            for ($file = 0; $file < 400; $file++) {
                file_put_contents(
                    $repository . '/finding-' . $file . '.php',
                    "<?php\ninclude \$_GET['path'];\n",
                );
            }
            $process = self::newProcess(
                [
                    PHP_BINARY,
                    $this->psalm,
                    'online',
                    '--repo=' . $repository,
                    '--static-only',
                    '--no-fix',
                    '--no-progress',
                    '--out=' . $workspace . '/output',
                ],
                dirname($this->psalm),
                self::agentEnvVarsToUnset(),
            );
            $process->start();

            $deadline = microtime(true) + 60.0;
            $checkpoint = null;
            do {
                $eventLogs = glob($workspace . '/output/runs/*/events.ndjson');
                if (is_array($eventLogs)
                    && count($eventLogs) === 1
                    && substr_count((string) file_get_contents($eventLogs[0]), '"event":"finding.persisted"') >= 11
                ) {
                    $checkpoint = dirname($eventLogs[0]) . '/run.partial.json';
                    break;
                }
                usleep(1_000);
            } while ($process->isRunning() && microtime(true) < $deadline);

            self::assertTrue($process->isRunning(), 'The run finished before its durable checkpoint advanced');
            self::assertIsString($checkpoint);
            $process->signal(SIGTERM);
            $process->wait();

            /** @var mixed $interrupted */
            $interrupted = json_decode(
                (string) file_get_contents($checkpoint),
                true,
                512,
                JSON_THROW_ON_ERROR,
            );
            self::assertIsArray($interrupted);
            self::assertSame('interrupted', $interrupted['status'] ?? null);
            self::assertGreaterThanOrEqual(10, $interrupted['summary']['static_findings'] ?? 0);
            self::assertSame([$repository], $interrupted['repositories'] ?? null);
            self::assertSame([], $interrupted['not_admitted_repositories'] ?? null);
        } finally {
            if ($process?->isRunning()) {
                $process->stop(5, SIGTERM);
            }
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineSignalUnwindsCleanup(): void
    {
        if (!function_exists('pcntl_signal') || !function_exists('posix_kill')) {
            self::markTestSkipped('pcntl and posix are required to verify signal cleanup');
        }

        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineSignal-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $script = $workspace . '/signal.php';
        $ready = $workspace . '/ready';
        $cleaned = $workspace . '/cleaned';
        $process = null;
        file_put_contents($script, <<<'PHP'
<?php
require $argv[4];
$recorder = new Psalm\Internal\Online\RunRecorder($argv[1]);
$recorder->checkpoint(['schema' => 'psalm-online/v1', 'status' => 'running']);
$recorder->installFailureHandlers(static function (int $_signal): void {
});
$runner = new Psalm\Internal\Online\ProcessRunner(null, $recorder);
$exit = 0;
try {
    $runner->run(
        [PHP_BINARY, '-r', 'file_put_contents($argv[1], (string) getmypid()); while (true) { usleep(10_000); }', $argv[2]],
        $argv[1],
        60,
    );
} catch (Psalm\Internal\Online\RunInterrupted $interrupted) {
    $exit = 128 + $interrupted->signal;
} finally {
    file_put_contents($argv[3], 'cleaned');
}
exit($exit);
PHP);

        try {
            $process = self::newProcess(
                [PHP_BINARY, $script, $workspace . '/run', $ready, $cleaned, dirname($this->psalm) . '/vendor/autoload.php'],
                $workspace,
                self::agentEnvVarsToUnset(),
            );
            $process->start();
            $deadline = microtime(true) + 30.0;
            while (!is_file($ready) && $process->isRunning() && microtime(true) < $deadline) {
                usleep(1_000);
            }
            self::assertTrue($process->isRunning());

            $process->signal(SIGTERM);
            self::assertSame(143, $process->wait(), $process->getErrorOutput());
            self::assertFileExists($cleaned);
            self::assertFalse(posix_kill((int) trim((string) file_get_contents($ready)), 0));
        } finally {
            if ($process?->isRunning()) {
                $process->stop(5, SIGTERM);
            }
            if (is_file($ready)) {
                $pid = (int) trim((string) file_get_contents($ready));
                if (posix_kill($pid, 0)) {
                    posix_kill($pid, SIGKILL);
                }
            }
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineSignalStopsEveryConcurrentChild(): void
    {
        if (!function_exists('pcntl_signal') || !function_exists('posix_kill')) {
            self::markTestSkipped('pcntl and posix are required to verify signal cleanup');
        }

        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineConcurrentSignal-'
            . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $script = $workspace . '/signal.php';
        $process = null;
        file_put_contents($script, <<<'PHP'
<?php
require $argv[2];
$recorder = new Psalm\Internal\Online\RunRecorder($argv[1] . '/run');
$runner = new Psalm\Internal\Online\ProcessRunner(null, $recorder);
$recorder->checkpoint(['schema' => 'psalm-online/v1', 'status' => 'running']);
$recorder->installFailureHandlers(static function (int $signal) use ($runner): void {
    $runner->stopAll($signal);
});
$futures = [];
for ($index = 0; $index < 3; $index++) {
    $ready = $argv[1] . '/ready-' . $index;
    $futures[] = Amp\async(static fn() => $runner->run(
        [PHP_BINARY, '-r', 'file_put_contents($argv[1], (string) getmypid()); while (true) { usleep(10000); }', $ready],
        $argv[1],
        5,
    ));
}
$exit = 0;
try {
    Amp\Future\await($futures);
} catch (Psalm\Internal\Online\RunInterrupted $interrupted) {
    $exit = 128 + $interrupted->signal;
}
exit($exit);
PHP);

        try {
            $process = self::newProcess(
                [PHP_BINARY, $script, $workspace, dirname($this->psalm) . '/vendor/autoload.php'],
                $workspace,
                self::agentEnvVarsToUnset(),
            );
            $process->start();
            $deadline = microtime(true) + 30.0;
            do {
                $ready = glob($workspace . '/ready-*');
                if (is_array($ready) && count($ready) === 3) {
                    break;
                }
                usleep(1_000);
            } while ($process->isRunning() && microtime(true) < $deadline);
            self::assertTrue($process->isRunning());
            self::assertIsArray($ready);
            self::assertCount(3, $ready);

            $process->signal(SIGTERM);
            self::assertSame(143, $process->wait(), $process->getErrorOutput());
            /** @var mixed $checkpoint */
            $checkpoint = json_decode(
                (string) file_get_contents($workspace . '/run/run.partial.json'),
                true,
                512,
                JSON_THROW_ON_ERROR,
            );
            self::assertIsArray($checkpoint);
            self::assertSame(
                'interrupted',
                $checkpoint['status'] ?? null,
                (string) file_get_contents($workspace . '/run/events.ndjson'),
            );
            foreach ($ready as $pidFile) {
                self::assertFalse(posix_kill((int) trim((string) file_get_contents($pidFile)), 0));
            }
        } finally {
            if ($process?->isRunning()) {
                $process->stop(5, SIGTERM);
            }
            $ready = glob($workspace . '/ready-*');
            if (is_array($ready)) {
                foreach ($ready as $pidFile) {
                    $pid = (int) trim((string) file_get_contents($pidFile));
                    if (posix_kill($pid, 0)) {
                        posix_kill($pid, SIGKILL);
                    }
                }
            }
            $filesystem->remove($workspace);
        }
    }

    public function testOnlinePublicReportOmitsPrivateRuntimeEvidence(): void
    {
        $report = PublicReport::sanitize([
            'schema' => 'psalm-online/v1',
            'artifacts' => '/private/run',
            'repository_errors' => [[
                'repository' => 'acme/app',
                'error' => 'secret process output',
                'reason_code' => 'repository/failed',
            ]],
            'diagnostics' => [[
                'id' => 'diagnostic-1',
                'reason_code' => 'verify/failed',
                'class' => 'RuntimeException',
                'message' => 'secret exception',
                'artifact' => 'diagnostics/diagnostic-1.json',
            ]],
            'findings' => [[
                'input' => ['companion_parameters' => ['password' => 'hunter2']],
                'sonnet_input' => ['companion_parameters' => ['token' => 'sonnet-secret']],
                'verification' => [
                    'exploited' => true,
                    'attack_sink_reached' => true,
                    'causal_effect_observed' => true,
                    'benign_control_passed' => true,
                    'attack_parameters' => ['password' => 'hunter2'],
                    'control_parameters' => ['password' => 'control-secret'],
                    'nonce' => 'private-nonce',
                    'reflection' => [
                        'parameters' => ['password' => 'hunter2'],
                        'evidence' => 'raw response',
                        'response_sha256' => 'reflection-hash',
                    ],
                    'proof' => [
                        'command' => 'curl --data password=hunter2',
                        'stdout' => 'raw HTTP response',
                        'output_safety' => 'oracle-proof',
                    ],
                    'stack' => [
                        'declared_build_failure' => 'secret build output',
                        'declared_launch_failure' => 'secret launch output',
                    ],
                ],
                'verification_attempts' => [
                    'sonnet' => [
                        'attack_parameters' => ['token' => 'sonnet-attempt-secret'],
                        'attack_sink_reached' => false,
                        'causal_effect_observed' => false,
                        'benign_control_passed' => true,
                        'proof' => ['command' => 'curl sonnet-attempt-secret'],
                    ],
                ],
            ]],
        ]);
        $json = json_encode($report, JSON_THROW_ON_ERROR);

        self::assertStringNotContainsString('hunter2', $json);
        self::assertStringNotContainsString('control-secret', $json);
        self::assertStringNotContainsString('sonnet-secret', $json);
        self::assertStringNotContainsString('sonnet-attempt-secret', $json);
        self::assertStringNotContainsString('raw HTTP response', $json);
        self::assertStringNotContainsString('secret process output', $json);
        self::assertStringNotContainsString('secret launch output', $json);
        self::assertStringNotContainsString('/private/run', $json);
        $findings = $report['findings'] ?? null;
        self::assertIsArray($findings);
        $finding = $findings[0] ?? null;
        self::assertIsArray($finding);
        $verification = $finding['verification'] ?? null;
        self::assertIsArray($verification);
        $proof = $verification['proof'] ?? null;
        self::assertIsArray($proof);
        self::assertSame('verifier-facts', $proof['output_safety'] ?? null);
        $proofStdout = $proof['stdout'] ?? null;
        self::assertIsString($proofStdout);
        self::assertStringContainsString(
            'causal effect observed: yes',
            $proofStdout,
        );
    }

    public function testOnlinePersistsDiagnosticsAndFailsIncompleteRuns(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnline-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);

        try {
            $process = self::newProcess(
                [
                    PHP_BINARY,
                    $this->psalm,
                    'online',
                    '--repo=not a valid repository',
                    '--out=' . $workspace,
                    '--limit=1',
                    '--no-progress',
                ],
                dirname($this->psalm),
                self::agentEnvVarsToUnset(),
            );
            $process->run();

            self::assertSame(1, $process->getExitCode());
            /** @var mixed $public */
            $public = json_decode($process->getOutput(), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($public);
            self::assertSame('completed-with-errors', $public['status'] ?? null);
            $publicErrors = $public['repository_errors'] ?? null;
            self::assertIsArray($publicErrors);
            $publicError = $publicErrors[0] ?? null;
            self::assertIsArray($publicError);
            self::assertSame('repository/materialize-failed', $publicError['reason_code'] ?? null);
            self::assertArrayNotHasKey('error', $publicError);
            $publicRuns = $public['repository_runs'] ?? null;
            self::assertIsArray($publicRuns);
            $publicRun = $publicRuns[0] ?? null;
            self::assertIsArray($publicRun);
            self::assertFalse($publicRun['declared_compose_allowed'] ?? true);

            $runs = glob($workspace . '/runs/*');
            self::assertIsArray($runs);
            self::assertCount(1, $runs);
            $run = $runs[0];
            self::assertFileExists($run . '/run.partial.json');
            self::assertFileExists($run . '/run.json');
            self::assertFileExists($run . '/report.json');
            /** @var mixed $private */
            $private = json_decode((string) file_get_contents($run . '/run.json'), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($private);
            $privateErrors = $private['repository_errors'] ?? null;
            self::assertIsArray($privateErrors);
            $privateError = $privateErrors[0] ?? null;
            self::assertIsArray($privateError);
            $privateErrorMessage = $privateError['error'] ?? null;
            self::assertIsString($privateErrorMessage);
            self::assertStringContainsString(
                'Remote repositories must use',
                $privateErrorMessage,
            );
            $diagnostic = $private['diagnostics'][0]['artifact'] ?? null;
            self::assertIsString($diagnostic);
            /** @var mixed $detail */
            $detail = json_decode(
                (string) file_get_contents($run . DIRECTORY_SEPARATOR . $diagnostic),
                true,
                512,
                JSON_THROW_ON_ERROR,
            );
            self::assertIsArray($detail);
            self::assertNotEmpty($detail['exceptions'][0]['trace'] ?? []);
            $events = (string) file_get_contents($run . '/events.ndjson');
            self::assertStringContainsString('"event":"repository.failed"', $events);
            self::assertStringContainsString('"event":"run.finished"', $events);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineStaticOnlyProducesV1WithoutStartingDocker(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnline-' . bin2hex(random_bytes(8));
        $source = $workspace . DIRECTORY_SEPARATOR . 'source';
        $output = $workspace . DIRECTORY_SEPARATOR . 'output';
        $filesystem = new Filesystem();
        $filesystem->mkdir($source);
        file_put_contents(
            $source . DIRECTORY_SEPARATOR . 'index.php',
            '<?php echo shell_exec($_GET[\'command\']);',
        );

        try {
            $process = self::newProcess(
                [
                    PHP_BINARY,
                    $this->psalm,
                    'online',
                    '--repo=' . $source,
                    '--out=' . $output,
                    '--limit=1',
                    '--static-only',
                    '--no-progress',
                ],
                dirname($this->psalm),
                self::agentEnvVarsToUnset(),
            );
            $process->mustRun();

            /** @var mixed $report */
            $report = json_decode($process->getOutput(), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($report);
            self::assertSame('psalm-online/v1', $report['schema'] ?? null);
            self::assertSame('completed', $report['status'] ?? null);
            $run = $report['run'] ?? null;
            self::assertIsArray($run);
            $tool = $run['tool'] ?? null;
            self::assertIsArray($tool);
            $commit = $tool['commit'] ?? null;
            self::assertIsString($commit);
            self::assertMatchesRegularExpression('/^[0-9a-f]{40}$/', $commit);
            self::assertSame(1, $report['summary']['static_findings'] ?? null);
            $findings = $report['findings'] ?? null;
            self::assertIsArray($findings);
            $finding = $findings[0] ?? null;
            self::assertIsArray($finding);
            $verification = $finding['verification'] ?? null;
            self::assertIsArray($verification);
            self::assertFalse($verification['supported'] ?? true);
            self::assertSame(
                'runtime-verification-disabled',
                $verification['reason'] ?? null,
            );
            $runs = glob($output . '/runs/*');
            self::assertIsArray($runs);
            self::assertCount(1, $runs);
            $events = (string) file_get_contents($runs[0] . '/events.ndjson');
            self::assertStringNotContainsString('"command":["docker"', $events);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineScannerWritesOnlySupportedIssuesToAReport(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnline-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $fakePsalm = $workspace . DIRECTORY_SEPARATOR . 'psalm.php';
        file_put_contents($fakePsalm, <<<'PHP'
        <?php
        $report = null;
        $issues = null;
        foreach ($argv as $argument) {
            if (str_starts_with($argument, '--report=')) {
                $report = substr($argument, strlen('--report='));
            } elseif (str_starts_with($argument, '--report-issues=')) {
                $issues = substr($argument, strlen('--report-issues='));
            }
        }
        if (!in_array('--output-format=count', $argv, true)
            || $issues !== 'TaintedShell,TaintedCallable,TaintedEval,TaintedInclude,TaintedSSRF,TaintedFile,'
                . 'TaintedSql,TaintedNosql,TaintedHtml,TaintedHtmlAttribute,TaintedUrlScheme,TaintedUnserialize'
            || !is_string($report)
        ) {
            fwrite(STDERR, 'The scanner did not request a bounded report');
            exit(3);
        }
        file_put_contents($report, "[]\n");
        echo "TaintedShell: 0\n";
        PHP);

        try {
            $scanner = new Scanner(new ProcessRunner(), $fakePsalm, 5);
            self::assertSame([], $scanner->scan($workspace));
            self::assertSame([], glob($workspace . DIRECTORY_SEPARATOR . '.psalm-online-report-*.json'));
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineScannerStreamsAReportLargerThanItsMemoryLimit(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineLargeReport-'
            . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $fakePsalm = $workspace . '/psalm.php';
        file_put_contents($fakePsalm, <<<'PHP'
<?php
$report = null;
foreach ($argv as $argument) {
    if (str_starts_with($argument, '--report=')) {
        $report = substr($argument, strlen('--report='));
    }
}
if (!is_string($report)) {
    exit(3);
}
$handle = fopen($report, 'wb');
fwrite($handle, '[');
$item = json_encode(['type' => 'InvalidReturnType', 'message' => str_repeat('x', 65_536)]);
for ($index = 0; $index < 800; $index++) {
    fwrite($handle, ($index === 0 ? '' : ',') . $item);
}
fwrite($handle, ']');
fclose($handle);
PHP);
        $wrapper = $workspace . '/scan.php';
        file_put_contents($wrapper, <<<'PHP'
<?php
require $argv[1];
$scanner = new Psalm\Internal\Online\Scanner(
    new Psalm\Internal\Online\ProcessRunner(),
    $argv[2],
    20,
);
echo count($scanner->scan($argv[3]));
PHP);

        try {
            $result = (new ProcessRunner())->run(
                [
                    PHP_BINARY,
                    '-d',
                    'memory_limit=64M',
                    $wrapper,
                    dirname(__DIR__, 2) . '/vendor/autoload.php',
                    $fakePsalm,
                    $workspace,
                ],
                $workspace,
                30,
            );
            self::assertSame(0, $result->exitCode, $result->stderr);
            self::assertSame('0', $result->stdout);
            self::assertSame([], glob($workspace . '/.psalm-online-report-*.json'));
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineDoesNotTreatAProjectFunctionAsARemovedPhpFunction(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnline-' . bin2hex(random_bytes(8));
        $source = $workspace . DIRECTORY_SEPARATOR . 'source';
        $filesystem = new Filesystem();
        $filesystem->mkdir($source);
        file_put_contents($source . DIRECTORY_SEPARATOR . 'index.php', <<<'PHP'
        <?php

        function mysql_to_rfc3339(string $date): string
        {
            return $date;
        }

        $action = $_GET['action'] ?? '';
        mysql_to_rfc3339($action);
        echo shell_exec("printf '%s' " . $_GET['host']);
        PHP);

        try {
            $process = self::newProcess(
                [
                    PHP_BINARY,
                    $this->psalm,
                    'online',
                    '--repo=' . $source,
                    '--out=' . $workspace . DIRECTORY_SEPARATOR . 'runs',
                    '--limit=1',
                    '--no-fix',
                    '--no-progress',
                ],
                dirname($this->psalm),
                self::agentEnvVarsToUnset(),
            );
            $process->mustRun();

            /** @var mixed $decoded */
            $decoded = json_decode($process->getOutput(), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($decoded);
            self::assertSame([], $decoded['repository_errors'] ?? null);
            self::assertSame(1, $decoded['summary']['static_findings'] ?? null);
            self::assertSame(1, $decoded['summary']['exploited'] ?? null);
            $finding = is_array($decoded['findings'][0] ?? null) ? $decoded['findings'][0] : [];
            $verification = is_array($finding['verification'] ?? null) ? $finding['verification'] : [];
            $stack = is_array($verification['stack'] ?? null) ? $verification['stack'] : [];
            self::assertSame('8.3', $stack['php_version'] ?? null);
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineExploitsAndFixesAllFourFamilies(): void
    {
        $fixture = __DIR__ . '/../fixtures/PsalmOnline';
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnline-' . bin2hex(random_bytes(8));
        $source = $workspace . DIRECTORY_SEPARATOR . 'source';
        $output = $source . DIRECTORY_SEPARATOR . 'runs' . DIRECTORY_SEPARATOR . 'psalm-online';
        $filesystem = new Filesystem();
        $filesystem->mirror($fixture, $source);
        $files = ['callable.php', 'include.php', 'shell.php', 'shell-traced.php', 'ssrf.php'];
        $originalHashes = [];
        foreach ($files as $file) {
            $originalHashes[$file] = hash_file('sha256', $source . DIRECTORY_SEPARATOR . $file);
        }

        try {
            $process = self::newProcess(
                [
                    PHP_BINARY,
                    $this->psalm,
                    'online',
                    '--repo=' . $source,
                    '--out=' . $output,
                    '--limit=1',
                    '--no-progress',
                ],
                dirname($this->psalm),
                self::agentEnvVarsToUnset(),
            );
            $process->mustRun();

            /** @var mixed $decoded */
            $decoded = json_decode($process->getOutput(), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($decoded);
            self::assertSame('psalm-online/v1', $decoded['schema'] ?? null);
            self::assertSame('completed', $decoded['status'] ?? null);
            self::assertSame(6, $decoded['summary']['static_findings'] ?? null);
            self::assertSame(6, $decoded['summary']['exploited'] ?? null);
            self::assertSame(5, $decoded['summary']['proven_fixes'] ?? null);
            self::assertSame([], $decoded['repository_errors'] ?? null);

            $runs = glob($output . DIRECTORY_SEPARATOR . 'runs' . DIRECTORY_SEPARATOR . '*');
            self::assertIsArray($runs);
            self::assertCount(1, $runs);
            $retainedCheckouts = glob($runs[0] . DIRECTORY_SEPARATOR . 'checkouts' . DIRECTORY_SEPARATOR . '*');
            self::assertIsArray($retainedCheckouts);
            self::assertSame([], $retainedCheckouts);
            $proofDirectories = glob(
                $runs[0] . DIRECTORY_SEPARATOR . 'artifacts'
                    . DIRECTORY_SEPARATOR . '*' . DIRECTORY_SEPARATOR . '*'
                    . DIRECTORY_SEPARATOR . 'original',
                GLOB_ONLYDIR,
            );
            self::assertIsArray($proofDirectories);
            self::assertNotSame([], $proofDirectories);
            foreach ($proofDirectories as $proofDirectory) {
                $permissions = fileperms($proofDirectory);
                self::assertIsInt($permissions);
                self::assertSame(0777, $permissions & 0777);
            }
            /** @var mixed $private */
            $private = json_decode(
                (string) file_get_contents($runs[0] . DIRECTORY_SEPARATOR . 'run.json'),
                true,
                512,
                JSON_THROW_ON_ERROR,
            );
            self::assertIsArray($private);
            $privateFindings = [];
            $rawPrivateFindings = $private['findings'] ?? null;
            self::assertIsArray($rawPrivateFindings);
            foreach (array_filter($rawPrivateFindings, is_array(...)) as $privateFinding) {
                if (is_string($privateFinding['fingerprint'] ?? null)) {
                    $privateFindings[$privateFinding['fingerprint']] = $privateFinding;
                }
            }

            $findings = $decoded['findings'] ?? null;
            self::assertIsArray($findings);
            $families = array_unique(array_column($findings, 'family'));
            sort($families);
            self::assertSame([
                'code-execution',
                'local-file-inclusion',
                'os-command-execution',
                'path-traversal',
                'server-side-request-forgery',
            ], $families);

            foreach ($findings as $finding) {
                if (!is_array($finding)) {
                    self::fail('Psalm online finding must be an object');
                }
                $verification = $finding['verification'] ?? null;
                if (!is_array($verification)) {
                    self::fail('Psalm online finding must contain verification');
                }
                $stack = $verification['stack'] ?? null;
                $proof = $verification['proof'] ?? null;
                $fingerprint = is_string($finding['fingerprint'] ?? null) ? $finding['fingerprint'] : '';
                $privateFinding = is_array($privateFindings[$fingerprint] ?? null)
                    ? $privateFindings[$fingerprint]
                    : [];
                $privateVerification = is_array($privateFinding['verification'] ?? null)
                    ? $privateFinding['verification']
                    : [];
                $privateProof = is_array($privateVerification['proof'] ?? null)
                    ? $privateVerification['proof']
                    : [];
                if (!is_array($stack) || !is_array($proof)) {
                    self::fail('Psalm online verification must contain its stack and proof');
                }
                $affected = is_string($finding['affected'] ?? null) ? $finding['affected'] : '';
                $proofCommand = is_string($privateProof['command'] ?? null) ? $privateProof['command'] : '';
                $proofOutput = is_string($privateProof['stdout'] ?? null) ? $privateProof['stdout'] : '';
                $family = is_string($finding['family'] ?? null) ? $finding['family'] : '';
                self::assertTrue($verification['exploited'] ?? false);
                self::assertTrue($verification['causal_effect_observed'] ?? false);
                self::assertTrue($verification['benign_control_passed'] ?? false);
                self::assertFalse($verification['control_effect_observed'] ?? true);
                self::assertSame('compose', $stack['strategy'] ?? null);
                self::assertStringContainsString('[1]', $affected);
                self::assertStringContainsString('[2]', $affected);
                self::assertStringContainsString('VULNERABLE:', $affected);
                self::assertStringContainsString('--data-urlencode', $proofCommand);
                self::assertSame('verifier-facts', $proof['output_safety'] ?? null);
                self::assertTrue($proof['command_redacted'] ?? false);
                self::assertArrayNotHasKey('command', $proof);
                self::assertArrayNotHasKey('attack_parameters', $verification);
                self::assertStringContainsString('=== Raw sandbox evidence ===', $proofOutput);
                self::assertStringContainsString('=== Verification facts ===', $proofOutput);
                self::assertStringContainsString('=== Raw HTTP response (bounded to 8000 bytes) ===', $proofOutput);
                self::assertStringContainsString('benign control produced attack artifact: no', $proofOutput);
                match ($family) {
                    'os-command-execution' => self::assertStringContainsString('id >', $proofCommand),
                    'code-execution' => self::assertStringContainsString('psalm_online_callable_', $proofCommand),
                    'local-file-inclusion' => self::assertStringContainsString('/psalm-online-proof/include-', $proofCommand),
                    'path-traversal' => self::assertStringContainsString('/etc/passwd', $proofCommand),
                    'server-side-request-forgery' => self::assertStringContainsString(
                        'http://psalm-online-callback:8080/',
                        $proofCommand,
                    ),
                    default => self::fail('Unexpected Psalm online family'),
                };
                if ($family === 'os-command-execution') {
                    self::assertStringContainsString('uid=', $proofOutput);
                    self::assertStringContainsString('gid=', $proofOutput);
                }
                if ($family === 'path-traversal') {
                    self::assertFalse($finding['fix']['available'] ?? true);
                    self::assertFalse($finding['fix']['proven'] ?? true);
                    self::assertSame('no-compatible-operator', $finding['fix']['reason'] ?? null);
                } else {
                    self::assertTrue($finding['fix']['proven'] ?? false);
                    self::assertTrue($finding['fix']['attack_blocked'] ?? false);
                    self::assertTrue($finding['fix']['benign_control_passed'] ?? false);
                    self::assertTrue($finding['fix']['restored_reproduction'] ?? false);
                    self::assertNotSame('', $finding['fix']['patch'] ?? '');
                    self::assertNotSame('', $finding['fix']['operator'] ?? '');
                }
            }

            foreach ($originalHashes as $file => $hash) {
                self::assertSame($hash, hash_file('sha256', $source . DIRECTORY_SEPARATOR . $file));
            }
            self::assertSame('', $process->getErrorOutput());
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineExploitsPriorityHighRiskFamilies(): void
    {
        $fixture = __DIR__ . '/../fixtures/PsalmOnlinePriority';
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlinePriority-'
            . bin2hex(random_bytes(8));
        $source = $workspace . DIRECTORY_SEPARATOR . 'source';
        $output = $source . DIRECTORY_SEPARATOR . 'runs' . DIRECTORY_SEPARATOR . 'psalm-online';
        $filesystem = new Filesystem();
        $filesystem->mirror($fixture, $source);

        try {
            $process = self::newProcess(
                [
                    PHP_BINARY,
                    $this->psalm,
                    'online',
                    '--repo=' . $source,
                    '--out=' . $output,
                    '--limit=1',
                    '--no-fix',
                    '--no-progress',
                ],
                dirname($this->psalm),
                self::agentEnvVarsToUnset(),
            );
            $process->setTimeout(1_800);
            $process->mustRun();

            /** @var mixed $decoded */
            $decoded = json_decode($process->getOutput(), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($decoded);
            self::assertSame([], $decoded['repository_errors'] ?? null);

            $runs = glob($output . DIRECTORY_SEPARATOR . 'runs' . DIRECTORY_SEPARATOR . '*');
            self::assertIsArray($runs);
            self::assertCount(1, $runs);
            /** @var mixed $private */
            $private = json_decode(
                (string) file_get_contents($runs[0] . DIRECTORY_SEPARATOR . 'run.json'),
                true,
                512,
                JSON_THROW_ON_ERROR,
            );
            self::assertIsArray($private);
            $rawFindings = $private['findings'] ?? null;
            self::assertIsArray($rawFindings);
            /** @var array<string, list<array<string, mixed>>> $byType */
            $byType = [];
            foreach (array_filter($rawFindings, is_array(...)) as $finding) {
                if (is_string($finding['issue_type'] ?? null)) {
                    $byType[$finding['issue_type']][] = $finding;
                }
            }

            foreach ([
                'TaintedFile',
                'TaintedSql',
                'TaintedEval',
                'TaintedHtml',
                'TaintedHtmlAttribute',
                'TaintedUrlScheme',
                'TaintedUnserialize',
                'TaintedNosql',
            ] as $type) {
                self::assertArrayHasKey($type, $byType, 'Scanner did not retain ' . $type);
                self::assertNotSame([], array_filter(
                    $byType[$type],
                    static fn(array $finding): bool => ($finding['verification']['exploited'] ?? false) === true,
                ), $type . ' did not produce a causally verified exploit');
            }

            self::assertCount(3, array_filter(
                $byType['TaintedFile'],
                static fn(array $finding): bool => ($finding['verification']['exploited'] ?? false) === true,
            ));
            foreach (['TaintedSql', 'TaintedNosql'] as $type) {
                $exploited = array_values(array_filter(
                    $byType[$type],
                    static fn(array $finding): bool => ($finding['verification']['exploited'] ?? false) === true,
                ));
                $proof = self::onlineProofOutput($exploited);
                self::assertStringContainsString('differs from negative control', $proof);
            }
            $unserialize = array_values(array_filter(
                $byType['TaintedUnserialize'],
                static fn(array $finding): bool => ($finding['verification']['exploited'] ?? false) === true,
            ));
            $unserializeProof = self::onlineProofOutput($unserialize);
            self::assertMatchesRegularExpression('/object:(?:stdClass|PsalmOnlineObject_)/', $unserializeProof);
            self::assertCount(2, $unserialize);
            foreach (['TaintedHtml', 'TaintedHtmlAttribute', 'TaintedUrlScheme'] as $type) {
                $exploited = array_values(array_filter(
                    $byType[$type],
                    static fn(array $finding): bool => ($finding['verification']['exploited'] ?? false) === true,
                ));
                $proof = self::onlineProofOutput($exploited);
                self::assertStringContainsString('/xss-', $proof);
            }
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineReachesAndFixesCodeWhereItsStackServesIt(): void
    {
        $fixture = __DIR__ . '/../fixtures/PsalmOnlineStacks';
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineStacks-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mirror($fixture, $workspace);

        try {
            $process = self::newProcess(
                [
                    PHP_BINARY,
                    $this->psalm,
                    'online',
                    '--repo=' . $workspace . DIRECTORY_SEPARATOR . 'served',
                    '--repo=' . $workspace . DIRECTORY_SEPARATOR . 'legacy',
                    '--out=' . $workspace . DIRECTORY_SEPARATOR . 'runs',
                    '--no-progress',
                ],
                dirname($this->psalm),
                self::agentEnvVarsToUnset(),
            );
            $process->setTimeout(1800);
            $process->mustRun();

            /** @var mixed $decoded */
            $decoded = json_decode($process->getOutput(), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($decoded);
            self::assertSame([], $decoded['repository_errors'] ?? null);
            $runs = glob($workspace . '/runs/runs/*');
            self::assertIsArray($runs);
            self::assertCount(1, $runs);
            $checkouts = glob($runs[0] . '/checkouts/*');
            self::assertIsArray($checkouts);
            self::assertSame([], $checkouts);
            /** @var mixed $private */
            $private = json_decode(
                (string) file_get_contents($runs[0] . '/run.json'),
                true,
                512,
                JSON_THROW_ON_ERROR,
            );
            self::assertIsArray($private);
            $findings = [];
            $rawPrivateFindings = $private['findings'] ?? null;
            self::assertIsArray($rawPrivateFindings);
            foreach (array_filter($rawPrivateFindings, is_array(...)) as $finding) {
                if (is_string($finding['file'] ?? null)) {
                    $findings[$finding['file']] = $finding;
                }
            }
            ksort($findings);
            self::assertSame(
                [
                    'app/pages/capital.php',
                    'app/pages/suffixed.php',
                    'app/tools/blacklist.php',
                    'app/tools/blind.php',
                    'app/tools/filtered.php',
                    'app/tools/guarded.php',
                    'app/tools/interpolated.php',
                    'app/tools/quoted.php',
                    'lookup.php',
                ],
                array_keys($findings),
            );
            foreach ($findings as $finding) {
                self::assertTrue($finding['verification']['exploited'] ?? false);
                self::assertSame('probe', $finding['verification']['route_resolution'] ?? null);
            }

            // The Dockerfile serves app/ at the web root.
            $guarded = $findings['app/tools/guarded.php'];
            self::assertTrue($guarded['fix']['proven'] ?? false);
            self::assertSame('dockerfile', $guarded['verification']['stack']['strategy'] ?? null);
            self::assertSame('/tools/guarded.php', $guarded['verification']['endpoint'] ?? null);
            // isset($_POST['Submit']) guards the sink of a $_REQUEST parameter.
            self::assertSame('POST', $guarded['verification']['method'] ?? null);
            self::assertSame('1', $guarded['verification']['attack_parameters']['Submit'] ?? null);
            self::assertSame('shell-sink-argument-escape-v1', $guarded['fix']['operator'] ?? null);
            self::assertStringContainsString('escapeshellarg((string) $host)', $guarded['fix']['patch'] ?? '');
            // The page echoes the command output, so `id` without the redirection shows the canary's identity.
            $identity = $guarded['verification']['reflection']['evidence'] ?? '';
            self::assertMatchesRegularExpression('/^uid=\d+/', $identity);
            self::assertSame('hello;id;#', $guarded['verification']['reflection']['parameters']['host'] ?? null);
            self::assertStringContainsString('# 2. Reflection', $guarded['verification']['proof']['command'] ?? '');
            $guardedOutput = $guarded['verification']['proof']['stdout'] ?? '';
            self::assertStringContainsString(
                'reflection response shows the effect, benign control response does not: yes',
                $guardedOutput,
            );
            self::assertStringContainsString("=== Raw HTTP response to the reflection request", $guardedOutput);
            self::assertSame(2, substr_count($guardedOutput, $identity));

            // The output is discarded, so only the canary shows the command ran.
            $blind = $findings['app/tools/blind.php']['verification'];
            self::assertIsArray($blind['reflection'] ?? null);
            self::assertNull($blind['reflection']['evidence']);
            self::assertStringNotContainsString('# 2. Reflection', $blind['proof']['command'] ?? '# 2. Reflection');
            self::assertStringContainsString(
                'reflection response shows the effect, benign control response does not: no',
                $blind['proof']['stdout'] ?? '',
            );

            // Only a value containing "file" reaches the include: the file:// forms of the payload and the control.
            $capital = $findings['app/pages/capital.php'];
            self::assertTrue($capital['fix']['proven'] ?? false);
            self::assertSame(2, $capital['verification']['attack_attempts'] ?? null);
            self::assertStringStartsWith(
                'file:///psalm-online-proof/include-',
                $capital['verification']['attack_parameters']['page'] ?? '',
            );
            self::assertSame('file:///dev/null', $capital['verification']['control_parameters']['page'] ?? null);
            self::assertSame('file:///etc/passwd', $capital['verification']['reflection']['parameters']['page'] ?? null);
            self::assertMatchesRegularExpression(
                '/^root:[^:]*:0:0:/',
                $capital['verification']['reflection']['evidence'] ?? '',
            );

            // The include appends ".php", so it cannot read /etc/passwd.
            $suffixed = $findings['app/pages/suffixed.php']['verification'];
            self::assertSame(1, $suffixed['attack_attempts'] ?? null);
            self::assertArrayHasKey('reflection', $suffixed);
            self::assertNull($suffixed['reflection']);

            // The page strips ';', the first separator the verifier tries.
            $filtered = $findings['app/tools/filtered.php'];
            self::assertTrue($filtered['fix']['proven'] ?? false);
            self::assertSame('/tools/filtered.php', $filtered['verification']['endpoint'] ?? null);
            self::assertGreaterThan(1, $filtered['verification']['attack_attempts'] ?? 0);
            self::assertSame('shell-sink-argument-escape-v1', $filtered['fix']['operator'] ?? null);

            // A filter that reassigns the variable stays before the escaping.
            $blacklist = $findings['app/tools/blacklist.php']['fix'];
            self::assertTrue($blacklist['proven'] ?? false);
            self::assertStringContainsString(
                '+echo shell_exec("printf \'%s\' " . escapeshellarg((string) $host));',
                $blacklist['patch'] ?? '',
            );
            self::assertStringNotContainsString('-$host = str_replace', $blacklist['patch'] ?? '');

            $interpolated = $findings['app/tools/interpolated.php']['fix'];
            self::assertTrue($interpolated['proven'] ?? false);
            self::assertStringContainsString(
                '"printf \'%s\' " . escapeshellarg((string) $host) . ""',
                $interpolated['patch'] ?? '',
            );

            // Inside shell double quotes escapeshellarg() does not stop $(...), so no fix is offered.
            self::assertFalse($findings['app/tools/quoted.php']['fix']['available'] ?? true);
            self::assertSame('no-compatible-operator', $findings['app/tools/quoted.php']['fix']['reason'] ?? null);

            // The declared base image does not exist, and mysql_connect() was removed in PHP 7.0.
            self::assertTrue($findings['lookup.php']['fix']['proven'] ?? false);
            $legacy = $findings['lookup.php']['verification']['stack'] ?? [];
            self::assertSame('php-project-adapter', $legacy['strategy'] ?? null);
            self::assertSame('5.6', $legacy['php_version'] ?? null);
            self::assertSame('dockerfile', $legacy['declared_strategy'] ?? null);
            self::assertStringContainsString('missing-base-image', $legacy['declared_build_failure'] ?? '');
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineFallsBackWhenDeclaredDockerfileHasNoPort(): void
    {
        $result = $this->runOnlineStackFixture('missing-port', ['--min-free-disk-gb=1']);

        self::assertStringContainsString(
            '"command":["docker","build","--pull","--force-rm","--tag","psalm-online-project:',
            $result['events'],
        );
        self::assertStringContainsString(
            '"command":["docker","image","rm","-f","psalm-online-project:',
            $result['events'],
        );
        self::assertStringContainsString(
            '"command":["docker","volume","create","psalm-online-php-workspace-',
            $result['events'],
        );
        self::assertStringContainsString(
            '"command":["docker","run","--rm","--name","psalm-online-php-initialize-',
            $result['events'],
        );
        self::assertStringContainsString(
            '"command":["docker","volume","rm","-f","psalm-online-php-workspace-',
            $result['events'],
        );
        $callbackRemovedAt = strrpos(
            $result['events'],
            '"command":["docker","rm","-f","psalm-online-callback-',
        );
        $volumeRemovedAt = strrpos(
            $result['events'],
            '"command":["docker","volume","rm","-f","psalm-online-php-workspace-',
        );
        self::assertIsInt($callbackRemovedAt);
        self::assertIsInt($volumeRemovedAt);
        self::assertLessThan($volumeRemovedAt, $callbackRemovedAt);
        self::assertStringNotContainsString(
            '"command":["docker","build","--force-rm","--tag","psalm-online-php-project:',
            $result['events'],
        );
        $finding = $result['finding'];
        self::assertTrue($finding['verification']['exploited'] ?? false);
        self::assertTrue($finding['fix']['proven'] ?? false);
        /** @var mixed $stack */
        $stack = $finding['verification']['stack'] ?? [];
        self::assertIsArray($stack);
        self::assertSame('php-project-adapter', $stack['strategy'] ?? null);
        self::assertSame('dockerfile', $stack['declared_strategy'] ?? null);
        /** @var mixed $declaredFailure */
        $declaredFailure = $stack['declared_launch_failure'] ?? null;
        self::assertIsString($declaredFailure);
        self::assertStringContainsString('does not expose an HTTP port', $declaredFailure);
    }

    public function testOnlineRetriesFailedDeclaredCleanupAfterFallback(): void
    {
        $docker = (new ExecutableFinder())->find('docker');
        self::assertIsString($docker);
        $attempts = sys_get_temp_dir() . DIRECTORY_SEPARATOR
            . 'PsalmOnlineCleanupAttempts-' . bin2hex(random_bytes(8));
        $imageFile = sys_get_temp_dir() . DIRECTORY_SEPARATOR
            . 'PsalmOnlineCleanupImage-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();

        try {
            $result = $this->runOnlineStackFixture(
                'missing-port',
                ['--min-free-disk-gb=1'],
                static function (string $workspace) use ($attempts, $docker, $imageFile): array {
                    $wrapperDirectory = $workspace . DIRECTORY_SEPARATOR . 'docker-wrapper';
                    mkdir($wrapperDirectory);
                    $wrapper = $wrapperDirectory . DIRECTORY_SEPARATOR . 'docker';
                    file_put_contents($wrapper, <<<'SH'
#!/bin/sh
set -eu
if [ "${1:-}" = image ] && [ "${2:-}" = rm ] && [ "${3:-}" = -f ]; then
    case "${4:-}" in
        psalm-online-project:*)
            count=0
            if [ -f "$PSALM_ONLINE_CLEANUP_ATTEMPTS" ]; then
                count=$(cat "$PSALM_ONLINE_CLEANUP_ATTEMPTS")
            fi
            count=$((count + 1))
            printf '%s' "$count" > "$PSALM_ONLINE_CLEANUP_ATTEMPTS"
            printf '%s\n' "$4" >> "$PSALM_ONLINE_CLEANUP_IMAGE"
            if [ "$count" -eq 1 ]; then
                exit 2
            fi
            ;;
    esac
fi
exec "$PSALM_ONLINE_REAL_DOCKER" "$@"
SH);
                    chmod($wrapper, 0700);
                    return [
                        'PATH' => $wrapperDirectory . PATH_SEPARATOR . (string) getenv('PATH'),
                        'PSALM_ONLINE_CLEANUP_ATTEMPTS' => $attempts,
                        'PSALM_ONLINE_CLEANUP_IMAGE' => $imageFile,
                        'PSALM_ONLINE_REAL_DOCKER' => $docker,
                    ];
                },
            );

            self::assertGreaterThanOrEqual(2, (int) file_get_contents($attempts));
            $images = file($imageFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            self::assertIsArray($images);
            $retriedImage = $images[0] ?? null;
            self::assertIsString($retriedImage);
            self::assertSame(
                2,
                substr_count(
                    $result['events'],
                    '"command":["docker","image","rm","-f","' . $retriedImage . '"]',
                ),
            );
        } finally {
            if (is_file($imageFile)) {
                $images = file($imageFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
                foreach (is_array($images) ? array_unique($images) : [] as $image) {
                    self::newProcess([$docker, 'image', 'rm', '-f', $image])->run();
                }
            }
            $filesystem->remove([$attempts, $imageFile]);
        }
    }

    public function testOnlineFallsBackWhenDeclaredContainerStopsDuringStartup(): void
    {
        $result = $this->runOnlineStackFixture('startup-failure');
        $portAttempts = [];
        foreach (explode("\n", trim($result['events'])) as $line) {
            /** @var mixed $event */
            $event = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($event);
            $command = $event['command'] ?? null;
            if (($event['event'] ?? null) !== 'process.started'
                || !is_array($command)
                || ($command[0] ?? null) !== 'docker'
                || ($command[1] ?? null) !== 'port'
                || !is_string($command[2] ?? null)
                || !str_starts_with($command[2], 'psalm-online-project-')
            ) {
                continue;
            }
            $portAttempts[$command[2]] = ($portAttempts[$command[2]] ?? 0) + 1;
        }
        self::assertNotSame([], $portAttempts);
        $maximumPortAttempts = 0;
        foreach ($portAttempts as $attempts) {
            if ($attempts > $maximumPortAttempts) {
                $maximumPortAttempts = $attempts;
            }
        }
        self::assertLessThanOrEqual(2, $maximumPortAttempts);

        $finding = $result['finding'];
        self::assertTrue($finding['verification']['exploited'] ?? false);
        self::assertTrue($finding['fix']['proven'] ?? false);
        /** @var mixed $stack */
        $stack = $finding['verification']['stack'] ?? [];
        self::assertIsArray($stack);
        self::assertSame('php-project-adapter', $stack['strategy'] ?? null);
        self::assertSame('dockerfile', $stack['declared_strategy'] ?? null);
        /** @var mixed $declaredFailure */
        $declaredFailure = $stack['declared_launch_failure'] ?? null;
        self::assertIsString($declaredFailure);
        self::assertStringContainsString('stopped during startup', $declaredFailure);
    }

    public function testOnlineFixesTracedHtmlWhenComposerDependenciesCannotBeInstalled(): void
    {
        $result = $this->runOnlineStackFixture('traced-html-composer-failure');
        $finding = $result['finding'];

        self::assertSame('TaintedHtml', $finding['issue_type'] ?? null);
        self::assertTrue($finding['verification']['exploited'] ?? false);
        self::assertTrue($finding['fix']['proven'] ?? false);
        self::assertSame('html-debug-output-escape-v1', $finding['fix']['operator'] ?? null);
        $patch = $finding['fix']['patch'] ?? null;
        self::assertIsString($patch);
        self::assertStringContainsString('ob_start()', $patch);
        self::assertStringContainsString('htmlspecialchars', $patch);
        $stack = $finding['verification']['stack'] ?? null;
        self::assertIsArray($stack);
        self::assertSame('php-project-adapter', $stack['strategy'] ?? null);
        self::assertStringContainsString(
            'composer install exited',
            (string) ($stack['generated_dependency_install_failure'] ?? ''),
        );
        self::assertSame(1, substr_count($result['events'], 'composer install --no-interaction'));
    }

    public function testOnlineInstrumentsShortEchoHtmlSinkReportedAcrossLines(): void
    {
        $result = $this->runOnlineStackFixture('short-echo-html');
        $finding = $result['finding'];

        self::assertSame('TaintedHtml', $finding['issue_type'] ?? null);
        self::assertTrue($finding['verification']['exploited'] ?? false);
        self::assertTrue($finding['fix']['proven'] ?? false);
        self::assertSame('html-output-escape-v1', $finding['fix']['operator'] ?? null);
        self::assertStringNotContainsString('Could not locate the reported sink', $result['events']);
    }

    public function testOnlineInstrumentsHtmlWrittenToAnOutputStream(): void
    {
        $result = $this->runOnlineStackFixture('output-stream-html', ['--min-free-disk-gb=1']);
        $finding = $result['finding'];

        self::assertSame('TaintedHtml', $finding['issue_type'] ?? null);
        $verification = $finding['verification'] ?? null;
        self::assertIsArray($verification);
        self::assertTrue($verification['attack_sink_reached'] ?? false);
        $proof = $verification['proof'] ?? null;
        self::assertIsArray($proof);
        $output = $proof['stdout'] ?? null;
        self::assertIsString($output);
        self::assertStringNotContainsString('Parse error', $output);
        self::assertStringNotContainsString('Could not locate the reported sink', $result['events']);
    }

    public function testOnlineAuthenticatesThroughSameEndpointSessionGate(): void
    {
        $result = $this->runOnlineStackFixture('session-auth');
        $finding = $result['finding'];
        $verification = $finding['verification'] ?? null;
        self::assertIsArray($verification);

        self::assertSame('TaintedFile', $finding['issue_type'] ?? null);
        self::assertTrue($verification['exploited'] ?? false);
        self::assertTrue($verification['attack_sink_reached'] ?? false);
        self::assertTrue($verification['benign_control_passed'] ?? false);
        self::assertSame(
            [
                'method' => 'POST',
                'path' => '/index.php',
                'credential_field' => 'pass',
                'cookie_names' => ['PHPSESSID'],
                'source' => 'same-entrypoint-literal',
            ],
            $verification['authentication'] ?? null,
        );
        $proof = $verification['proof'] ?? null;
        self::assertIsArray($proof);
        $command = $proof['command'] ?? null;
        self::assertIsString($command);
        self::assertStringContainsString('PSALM_ONLINE_AUTH_VALUE', $command);
        self::assertStringContainsString('--cookie-jar', $command);
        self::assertStringContainsString('if [ -z "${PSALM_ONLINE_COOKIE_JAR:-}" ]; then', $command);
        self::assertStringContainsString('trap \'rm -f "$PSALM_ONLINE_COOKIE_JAR"\' EXIT', $command);
        self::assertStringNotContainsString('fixture-password', $command);
    }

    public function testOnlinePathReadIgnoresTheReflectedCanaryPath(): void
    {
        $result = $this->runOnlineStackFixture('path-read-reflected-path');
        $matching = array_values(array_filter(
            $result['findings'],
            static fn(array $finding): bool => ($finding['issue_type'] ?? null) === 'TaintedFile',
        ));
        self::assertCount(1, $matching);
        $finding = $matching[0];
        $verification = $finding['verification'] ?? null;
        self::assertIsArray($verification);

        self::assertSame('TaintedFile', $finding['issue_type'] ?? null);
        self::assertTrue($verification['attack_sink_reached'] ?? false);
        self::assertTrue($verification['causal_effect_observed'] ?? false);
        self::assertFalse($verification['control_effect_observed'] ?? true);
        self::assertTrue($verification['benign_control_passed'] ?? false);
        self::assertTrue($verification['exploited'] ?? false);
    }

    public function testOnlineProvesAnAttackerSelectedDirectoryListing(): void
    {
        $result = $this->runOnlineStackFixture('path-directory-read', ['--min-free-disk-gb=1']);
        $finding = $result['finding'];
        $verification = $finding['verification'] ?? null;
        self::assertIsArray($verification);

        self::assertSame('TaintedFile', $finding['issue_type'] ?? null);
        self::assertSame('scandir', $finding['input']['sink_api'] ?? null);
        self::assertTrue($verification['attack_sink_reached'] ?? false);
        self::assertTrue($verification['causal_effect_observed'] ?? false);
        self::assertFalse($verification['control_effect_observed'] ?? true);
        self::assertTrue($verification['benign_control_passed'] ?? false);
        self::assertTrue($verification['exploited'] ?? false);
        $proof = $verification['proof']['stdout'] ?? null;
        self::assertIsString($proof);
        self::assertStringContainsString('.listing-proof', $proof);
        self::assertStringContainsString('=== Verifier-captured directory listing ===', $proof);
        self::assertStringNotContainsString('=== Raw sandbox evidence ===', $proof);
    }

    public function testOnlineProvesAnAttackerSelectedGlob(): void
    {
        $result = $this->runOnlineStackFixture('path-glob-read', ['--min-free-disk-gb=1']);
        $finding = $result['finding'];
        $verification = $finding['verification'] ?? null;
        self::assertIsArray($verification);

        self::assertSame('TaintedFile', $finding['issue_type'] ?? null);
        self::assertSame('glob', $finding['input']['sink_api'] ?? null);
        $attackParameters = $verification['attack_parameters'] ?? null;
        self::assertIsArray($attackParameters);
        $attackPath = $attackParameters['path'] ?? null;
        self::assertIsString($attackPath);
        self::assertStringEndsWith('/*', $attackPath);
        self::assertTrue($verification['attack_sink_reached'] ?? false);
        self::assertTrue($verification['causal_effect_observed'] ?? false);
        self::assertFalse($verification['control_effect_observed'] ?? true);
        self::assertTrue($verification['benign_control_passed'] ?? false);
        self::assertTrue($verification['exploited'] ?? false);
    }

    public function testOnlineInstrumentsFileOptionsPassedToCurlSetoptArray(): void
    {
        $result = $this->runOnlineStackFixture('curl-file-option', ['--min-free-disk-gb=1']);
        $finding = $result['finding'];

        self::assertSame('TaintedFile', $finding['issue_type'] ?? null);
        $verification = $finding['verification'] ?? null;
        self::assertIsArray($verification);
        self::assertTrue($verification['attack_sink_reached'] ?? false);
        $proof = $verification['proof'] ?? null;
        self::assertIsArray($proof);
        $output = $proof['stdout'] ?? null;
        self::assertIsString($output);
        self::assertStringNotContainsString('Parse error', $output);
        self::assertStringNotContainsString('Could not locate the reported sink', $result['events']);
    }

    public function testOnlineBreaksOutOfAQuotedHtmlAttribute(): void
    {
        $result = $this->runOnlineStackFixture('xss-attribute-breakout', ['--min-free-disk-gb=1']);
        $finding = $result['finding'];
        $verification = $finding['verification'] ?? null;
        self::assertIsArray($verification);

        self::assertSame('TaintedHtml', $finding['issue_type'] ?? null);
        self::assertTrue($verification['attack_sink_reached'] ?? false);
        self::assertTrue($verification['causal_effect_observed'] ?? false);
        self::assertFalse($verification['control_effect_observed'] ?? true);
        self::assertTrue($verification['benign_control_passed'] ?? false);
        self::assertTrue($verification['exploited'] ?? false);
        self::assertSame(2, $verification['attack_attempts'] ?? null);
        $nonce = $verification['nonce'] ?? null;
        self::assertIsString($nonce);
        $proof = $verification['proof'] ?? null;
        self::assertIsArray($proof);
        $command = $proof['command'] ?? null;
        self::assertIsString($command);
        self::assertStringContainsString('/xss-' . $nonce . '-1', $command);
    }

    public function testOnlineBoundsDiscoveryForAnUnservedController(): void
    {
        $result = $this->runOnlineStackFixture('unserved-controller', ['--verify-timeout=3']);
        $finding = $result['finding'];
        $verification = $finding['verification'] ?? null;
        self::assertIsArray($verification);
        $routeProbe = $verification['route_probe'] ?? null;
        self::assertIsArray($routeProbe);

        self::assertFalse($verification['exploited'] ?? true);
        self::assertSame('repository-path', $verification['route_resolution'] ?? null);
        self::assertSame('stable-http-miss', $routeProbe['reason'] ?? null);
        self::assertLessThanOrEqual(3_500, $routeProbe['elapsed_ms'] ?? PHP_INT_MAX);
        self::assertGreaterThan(0, $routeProbe['attempts'] ?? 0);
        self::assertStringContainsString('verify/route-not-served', $result['events']);
    }

    public function testOnlineStopsRepeatingAnUnhealthyRepositoryRuntime(): void
    {
        $result = $this->runOnlineStackFixture('unhealthy-runtime', ['--verify-timeout=3']);

        self::assertSame(3, substr_count($result['events'], '"event":"finding.original_verification.finished"'));
        self::assertSame(0, substr_count($result['events'], '"event":"finding.original_verification.skipped"'));
        self::assertSame(1, substr_count($result['events'], '"event":"repository.verification.circuit_opened"'));
        self::assertSame(1, substr_count($result['events'], '"event":"repository.verification.deferred"'));
        self::assertSame(1, substr_count($result['events'], '"remaining_candidates":7'));
        self::assertSame(2, substr_count($result['events'], 'verify/repository-runtime-circuit-open'));
    }

    public function testOnlineBoundsDynamicAttemptsPerRepository(): void
    {
        $result = $this->runOnlineStackFixture(
            'verification-budget',
            ['--verify-timeout=3', '--min-free-disk-gb=1'],
        );

        self::assertSame(8, substr_count($result['events'], '"event":"finding.original_verification.finished"'));
        self::assertSame(0, substr_count($result['events'], '"event":"finding.original_verification.skipped"'));
        self::assertSame(1, substr_count($result['events'], '"event":"repository.verification.budget_exhausted"'));
        self::assertSame(1, substr_count($result['events'], '"event":"repository.verification.deferred"'));
        self::assertSame(1, substr_count($result['events'], '"remaining_candidates":2'));
        self::assertSame(2, substr_count($result['events'], 'verify/repository-attempt-budget-exhausted'));
        $repositoryRun = $result['document']['repository_runs'][0] ?? null;
        self::assertIsArray($repositoryRun);
        self::assertSame('partially-verified', $repositoryRun['status'] ?? null);
        self::assertSame(
            [
                'reason_code' => 'verify/repository-attempt-budget-exhausted',
                'processed_candidates' => 8,
                'remaining_candidates' => 2,
                'candidate_artifact' => $repositoryRun['candidate_artifact'] ?? null,
                'diagnostic_id' => null,
            ],
            $repositoryRun['verification_deferred'] ?? null,
        );
        $phases = $repositoryRun['phases'] ?? null;
        self::assertIsArray($phases);
        $verifyPhase = $phases['verify'] ?? null;
        self::assertIsArray($verifyPhase);
        self::assertSame('partial', $verifyPhase['outcome'] ?? null);
        self::assertSame(1, $result['document']['stats']['repositories_partially_verified'] ?? null);
    }

    /** @param list<array<array-key, mixed>> $findings */
    private static function onlineProofOutput(array $findings): string
    {
        $finding = $findings[0] ?? null;
        self::assertIsArray($finding);
        $verification = $finding['verification'] ?? null;
        self::assertIsArray($verification);
        $proof = $verification['proof'] ?? null;
        self::assertIsArray($proof);
        $output = $proof['stdout'] ?? null;
        self::assertIsString($output);
        return $output;
    }

    /**
     * @param list<string> $extraArguments
     * @param null|Closure(non-empty-string): array<string, string|false> $environment
     * @return array{
     *     finding: array<array-key, mixed>,
     *     findings: list<array<array-key, mixed>>,
     *     events: string,
     *     document: array<array-key, mixed>
     * }
     */
    private function runOnlineStackFixture(
        string $name,
        array $extraArguments = [],
        ?Closure $environment = null,
    ): array {
        $fixture = __DIR__ . '/../fixtures/PsalmOnlineStacks/' . $name;
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineStack-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mirror($fixture, $workspace);

        try {
            $processEnvironment = $environment === null ? [] : $environment($workspace);
            $process = self::newProcess(
                [...[
                    PHP_BINARY,
                    $this->psalm,
                    'online',
                    '--repo=' . $workspace,
                    '--out=' . $workspace . DIRECTORY_SEPARATOR . 'runs',
                    '--no-progress',
                ], ...$extraArguments],
                dirname($this->psalm),
                [...$processEnvironment, ...self::agentEnvVarsToUnset()],
            );
            $process->setTimeout(600);
            $process->mustRun();

            $runs = glob($workspace . '/runs/runs/*');
            self::assertIsArray($runs);
            self::assertCount(1, $runs);
            $checkouts = glob($runs[0] . '/checkouts/*');
            self::assertIsArray($checkouts);
            self::assertSame([], $checkouts);
            /** @var mixed $private */
            $private = json_decode(
                (string) file_get_contents($runs[0] . '/run.json'),
                true,
                512,
                JSON_THROW_ON_ERROR,
            );
            self::assertIsArray($private);
            $events = file_get_contents($runs[0] . '/events.ndjson');
            self::assertIsString($events);
            $findings = $private['findings'] ?? null;
            self::assertIsArray($findings);
            $finding = $findings[0] ?? null;
            self::assertIsArray($finding);
            /** @var list<array<array-key, mixed>> $findings */
            return ['finding' => $finding, 'findings' => $findings, 'events' => $events, 'document' => $private];
        } finally {
            $filesystem->remove($workspace);
        }
    }

    public function testOnlineSynchronizesVerifiedFindingsToSatori(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineSync-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $cli = $workspace . DIRECTORY_SEPARATOR . 'satori-v2';
        $synced = $workspace . DIRECTORY_SEPARATOR . 'synced';
        $confirmed = $workspace . DIRECTORY_SEPARATOR . 'confirmed';
        $script = <<<'SH'
#!/bin/sh
set -eu
case " $* " in
  *" issue psalm-issue status TP "*)
    : > "__CONFIRMED__"
    ;;
  *" issues psalm-report "*)
    STATUS=OPEN
    if [ -f "__CONFIRMED__" ]; then STATUS=TP; fi
    printf '{"items":[{"id":"psalm-issue","status":"%s","source":"TOOL","exploitability":"EXPLOITABLE","repository":"acme/app"}]}\n' "$STATUS"
    ;;
  *" reports search "*)
    if [ -f "__SYNCED__" ]; then
      printf '%s\n' '{"items":[{"id":"psalm-report"}]}'
    else
      printf '%s\n' 'No reports found.'
    fi
    ;;
  *" local "*)
    PREVIOUS=""
    for ARG in "$@"; do
      if [ "$PREVIOUS" = "local" ]; then
        grep -F 'video: https://youtu.be/FOX1lDDR_ro' "$ARG/.satori.yml" >/dev/null
        break
      fi
      PREVIOUS="$ARG"
    done
    : > "__SYNCED__"
    printf '%s\n' '{"id":"psalm-report"}'
    ;;
  *)
    printf 'unexpected command: %s\n' "$*" >&2
    exit 2
    ;;
esac
SH;
        $script = str_replace(['__SYNCED__', '__CONFIRMED__'], [$synced, $confirmed], $script);
        file_put_contents($cli, $script);
        chmod($cli, 0700);

        try {
            $options = Options::parse([
                'psalm',
                'online',
                '--satori-sync',
                '--satori-cli=' . $cli,
                '--no-progress',
            ]);
            $finding = [
                'fingerprint' => 'psalm-fingerprint',
                'repository' => 'https://github.com/acme/app.git',
                'revision' => str_repeat('a', 40),
                'verification' => ['exploited' => true],
                'fix' => ['proven' => true, 'patch' => "--- a/a.php\n+++ b/a.php\n"],
            ];
            $result = (new SatoriSynchronizer(new ProcessRunner()))->synchronize(
                ['findings' => [$finding]],
                $workspace,
                $options,
            );

            self::assertSame('synchronized', $result[0]['status'] ?? null);
            self::assertSame('psalm-report', $result[0]['execution_id'] ?? null);
            self::assertSame(['psalm-issue'], $result[0]['issue_ids'] ?? null);
            self::assertFileExists($synced);
            self::assertFileExists($confirmed);
        } finally {
            $filesystem->remove($workspace);
        }
    }
}
