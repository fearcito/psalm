<?php

declare(strict_types=1);

namespace Psalm\Internal\Cli;

use Amp\Future;
use Closure;
use InvalidArgumentException;
use Psalm\Internal\CliUtils;
use Psalm\Internal\Mcp\ProcessGroup;
use Psalm\Internal\Online\AdjustableSemaphore;
use Psalm\Internal\Online\EvolutionStore;
use Psalm\Internal\Online\Fixer;
use Psalm\Internal\Online\OnlineControl;
use Psalm\Internal\Online\Options;
use Psalm\Internal\Online\ProcessRunner;
use Psalm\Internal\Online\PublicReport;
use Psalm\Internal\Online\RepositoryManager;
use Psalm\Internal\Online\RepositoryStackUnavailable;
use Psalm\Internal\Online\ResourceMonitor;
use Psalm\Internal\Online\RunDeadlineReached;
use Psalm\Internal\Online\RunInterrupted;
use Psalm\Internal\Online\RunRecorder;
use Psalm\Internal\Online\RunWindow;
use Psalm\Internal\Online\SatoriSynchronizer;
use Psalm\Internal\Online\Scanner;
use Psalm\Internal\Online\SonnetPlanner;
use Psalm\Internal\Online\StackLauncher;
use Psalm\Internal\Online\Verifier;
use RuntimeException;
use SebastianBergmann\Diff\Differ;
use SebastianBergmann\Diff\Output\StrictUnifiedDiffOutputBuilder;
use Throwable;

use function Amp\Future\awaitAll;
use function Amp\async;
use function array_count_values;
use function array_filter;
use function array_map;
use function array_slice;
use function array_values;
use function basename;
use function bin2hex;
use function chmod;
use function count;
use function defined;
use function dirname;
use function file_get_contents;
use function file_put_contents;
use function fwrite;
use function getenv;
use function gmdate;
use function hash;
use function is_array;
use function is_dir;
use function is_file;
use function is_string;
use function json_encode;
use function ksort;
use function max;
use function microtime;
use function preg_match;
use function random_bytes;
use function realpath;
use function str_starts_with;
use function strlen;
use function substr;
use function trim;

use const DIRECTORY_SEPARATOR;
use const JSON_INVALID_UTF8_SUBSTITUTE;
use const JSON_PRETTY_PRINT;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const PHP_BINARY;
use const PHP_EOL;
use const PSALM_VERSION;
use const STDERR;

/** @internal */
final class Online
{
    /**
     * @param array<int, string> $argv
     * @psalm-cli-only
     * @psalm-impure
     */
    public static function dispatch(array $argv): void
    {
        if (($argv[1] ?? null) !== 'online') {
            return;
        }

        ProcessGroup::enter();
        CliUtils::checkRuntimeRequirements();
        CliUtils::requireAutoloaders(dirname(__DIR__, 4), false, 'vendor', false);
        exit(self::run($argv));
    }

    /**
     * @param array<int, string> $argv
     * @psalm-cli-only
     */
    public static function run(array $argv): int
    {
        $recorder = null;
        try {
            $options = Options::parse(array_values($argv));
            if ($options->help) {
                echo self::help();
                return 0;
            }

            $psalm = self::psalmExecutable($argv);

            $runDirectory = $options->outputDirectory . DIRECTORY_SEPARATOR . 'runs' . DIRECTORY_SEPARATOR
                . gmdate('Ymd\THis\Z') . '-' . bin2hex(random_bytes(4));
            $checkouts = $runDirectory . DIRECTORY_SEPARATOR . 'checkouts';
            $artifacts = $runDirectory . DIRECTORY_SEPARATOR . 'artifacts';
            RepositoryManager::makeDirectory($checkouts);
            RepositoryManager::makeDirectory($artifacts);
            chmod($runDirectory, 0700);

            $recorder = new RunRecorder($runDirectory);
            $runWindow = $options->runMinutes === null
                ? null
                : RunWindow::fromMinutes($options->runMinutes, $options->runDrainMinutes);
            $processRunner = new ProcessRunner($runWindow, $recorder);
            $recorder->installFailureHandlers(static function (int $signal) use ($processRunner): void {
                $processRunner->stopAll($signal);
            });
            $run = [
                'id' => basename($runDirectory),
                'started_at' => gmdate('Y-m-d\TH:i:s\Z'),
                'finished_at' => null,
                'duration_ms' => null,
                'outcome_reason_code' => null,
                'tool' => self::toolMetadata($psalm, $processRunner),
                'configuration' => self::configuration($options),
            ];
            $recorder->event('run.started', [
                'run_id' => $run['id'],
                'configuration' => $run['configuration'],
            ]);

            $repositoryManager = new RepositoryManager(
                $processRunner,
                /**
                 * @param array{
                 *     slice: int,
                 *     slices: int,
                 *     start: string,
                 *     end: string,
                 *     quota: int,
                 *     discovered: int
                 * } $progress
                 */
                discoveryProgress: static function (array $progress) use ($options, $recorder): void {
                    $recorder->event('discovery.slice', $progress);
                    self::progress(
                        $options,
                        'discovering slice ' . $progress['slice'] . '/' . $progress['slices']
                            . ' (' . $progress['start'] . ' to ' . $progress['end'] . '), '
                            . $progress['discovered'] . ' unique repositories so far',
                    );
                },
            );
            $scanner = new Scanner($processRunner, $psalm, $options->scanTimeout);
            $stackLauncher = new StackLauncher($processRunner, $options->buildTimeout, $options->verifyTimeout);
            $verifier = new Verifier($stackLauncher, $options->verifyTimeout);
            $fixer = new Fixer();
            $evolution = new EvolutionStore($options->outputDirectory, $recorder);
            $targets = $repositoryManager->targets($options);
            try {
                $state = self::runRepositories(
                    $targets,
                    $runDirectory,
                    $checkouts,
                    $artifacts,
                    $repositoryManager,
                    $scanner,
                    $verifier,
                    $fixer,
                    $evolution,
                    $processRunner,
                    $options,
                    $recorder,
                    $runWindow,
                    $run,
                );
            } finally {
                $stackLauncher->stopAll();
            }
            $findings = $state['findings'];
            $repositoryErrors = $state['repository_errors'];
            $repositoryRuns = $state['repository_runs'];
            $diagnostics = $recorder->diagnostics();
            $attemptedTargets = $state['attempted_targets'];
            $deadlineReached = $state['deadline_reached'];
            $resourceExhausted = $state['resource_exhausted'];

            $status = $resourceExhausted
                ? 'resource-exhausted'
                : ($deadlineReached || $runWindow?->expired() === true
                    ? 'deadline-reached'
                    : ($repositoryErrors === [] ? 'completed' : 'completed-with-errors'));
            $document = self::document(
                $runDirectory,
                $attemptedTargets,
                array_slice($targets, count($attemptedTargets)),
                $findings,
                $repositoryErrors,
                $runWindow,
                $status,
                $repositoryRuns,
                $diagnostics,
                $run,
            );
            if ($options->satoriSync && !$deadlineReached && !$resourceExhausted) {
                self::progress($options, 'synchronizing verified findings to Satori');
                try {
                    $document['satori'] = (new SatoriSynchronizer($processRunner))->synchronize(
                        PublicReport::sanitize(['findings' => $findings]),
                        $runDirectory,
                        $options,
                    );
                } catch (RunDeadlineReached) {
                    $deadlineReached = true;
                    $document['satori'] = ['skipped' => true, 'reason' => 'run-deadline-reached'];
                    self::progress($options, 'run deadline reached while synchronizing to Satori');
                }
            } elseif ($options->satoriSync) {
                $document['satori'] = [
                    'skipped' => true,
                    'reason' => $resourceExhausted ? 'run-resource-exhausted' : 'run-deadline-reached',
                ];
            }
            if ($runWindow !== null) {
                $document['run_window'] = $runWindow->metadata();
                $document['run_window']['deadline_reached'] = $deadlineReached || $runWindow->expired();
            }
            $status = $resourceExhausted
                ? 'resource-exhausted'
                : ($deadlineReached || $runWindow?->expired() === true
                    ? 'deadline-reached'
                    : ($repositoryErrors === [] ? 'completed' : 'completed-with-errors'));
            $document['status'] = $status;
            $run['finished_at'] = gmdate('Y-m-d\TH:i:s\Z');
            $run['duration_ms'] = $recorder->elapsedMilliseconds();
            $run['outcome_reason_code'] = match ($status) {
                'resource-exhausted' => 'run/low-disk-space',
                'deadline-reached' => 'run/deadline-reached',
                'completed-with-errors' => 'run/repository-errors',
                default => null,
            };
            $document['run'] = $run;
            $document['outcome_reason_code'] = $run['outcome_reason_code'];
            $recorder->event('run.finished', [
                'outcome' => $status,
                'reason_code' => $run['outcome_reason_code'],
                'duration_ms' => $run['duration_ms'],
            ]);
            $publicDocument = PublicReport::sanitize($document);
            $recorder->writePublicReport($publicDocument);
            $recorder->finish($document);
            $json = json_encode(
                $publicDocument,
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR,
            )
                . PHP_EOL;
            echo $json;

            return $status === 'completed' ? 0 : 1;
        } catch (InvalidArgumentException $e) {
            fwrite(STDERR, $e->getMessage() . PHP_EOL . self::help());
            return 2;
        } catch (RunInterrupted $e) {
            return 128 + $e->signal;
        } catch (Throwable $e) {
            if ($recorder !== null) {
                try {
                    $recorder->fail($e, 'run/failed');
                } catch (Throwable) {
                }
            }
            fwrite(STDERR, 'psalm online failed: ' . $e->getMessage() . PHP_EOL);
            return 1;
        }
    }

    /**
     * @param list<string> $targets
     * @param array<string, mixed> $run
     * @return array{
     *     attempted_targets: list<string>,
     *     findings: list<array<string, mixed>>,
     *     repository_errors: list<array<string, mixed>>,
     *     repository_runs: list<array<string, mixed>>,
     *     deadline_reached: bool,
     *     resource_exhausted: bool
     * }
     */
    private static function runRepositories(
        array $targets,
        string $runDirectory,
        string $checkouts,
        string $artifacts,
        RepositoryManager $repositoryManager,
        Scanner $scanner,
        Verifier $verifier,
        Fixer $fixer,
        EvolutionStore $evolution,
        ProcessRunner $processRunner,
        Options $options,
        RunRecorder $recorder,
        ?RunWindow $runWindow,
        array $run,
    ): array {
        /** @var array<int, array{
         *     repository_run: array<string, mixed>,
         *     findings: list<array<string, mixed>>,
         *     repository_errors: list<array<string, mixed>>,
         *     deadline_reached: bool
         * }> $completed
         */
        $completed = [];
        /** @var array<int, array{
         *     repository_run: array<string, mixed>,
         *     findings: list<array<string, mixed>>,
         *     repository_errors: list<array<string, mixed>>
         * }> $activeStates
         */
        $activeStates = [];
        /** @var array<int, Future<array{
         *     repository_run: array<string, mixed>,
         *     findings: list<array<string, mixed>>,
         *     repository_errors: list<array<string, mixed>>,
         *     deadline_reached: bool
         * }>> $active
         */
        $active = [];
        $attemptedTargets = [];
        $deadlineReached = false;
        $resourceExhausted = false;
        $drainingReported = false;
        $next = 0;
        $sonnetQueued = 0;
        $completedRepositories = 0;
        $completedFindings = 0;
        $completedExploits = 0;
        $completedFixes = 0;
        $completedRepositoryFailures = 0;
        $completedVerificationFailures = 0;
        $sonnetEnabled = $options->parallelSonnet > 0
            && ($options->sonnetExplicitTargets
                || ($options->repositories === [] && $options->repositoriesFile === null));
        $staticSlots = new AdjustableSemaphore(max(1, $options->staticParallel));
        $deterministicSlots = new AdjustableSemaphore(max(1, $options->parallelDeterministic));
        $sonnetSlots = $sonnetEnabled ? new AdjustableSemaphore(max(1, $options->parallelSonnet)) : null;
        $dockerSlots = new AdjustableSemaphore(max(1, $options->parallelDocker));
        $semaphores = [
            'static' => $staticSlots,
            'deterministic' => $deterministicSlots,
            'docker' => $dockerSlots,
        ];
        if ($sonnetSlots !== null) {
            $semaphores['sonnet'] = $sonnetSlots;
        }
        $recorder->installFailureHandlers(
            static function (int $signal) use ($processRunner, $semaphores): void {
                $processRunner->stopAll($signal);
                foreach ($semaphores as $semaphore) {
                    $semaphore->interrupt($signal);
                }
            },
        );
        $control = OnlineControl::listen($runDirectory, $semaphores, $recorder);
        $resources = new ResourceMonitor(
            $recorder,
            $control->limits(...),
            $runDirectory,
            $options->minFreeDiskGb * 1_073_741_824,
        );
        $resources->start();
        $sonnetPlanner = $sonnetEnabled
            ? new SonnetPlanner($processRunner, $options->sonnetModel, $options->sonnetTimeout, $recorder)
            : null;

        $recorder->event('discovery.finished', ['target_count' => count($targets)]);
        $checkpoint = static function () use (
            &$activeStates,
            &$completed,
            &$attemptedTargets,
            $targets,
            $recorder,
            $runDirectory,
            $runWindow,
            $run,
        ): void {
            $states = $completed;
            foreach ($activeStates as $index => $state) {
                $states[$index] = [
                    ...$state,
                    'deadline_reached' => false,
                ];
            }
            ksort($states);
            $findings = [];
            $repositoryErrors = [];
            $repositoryRuns = [];
            foreach ($states as $state) {
                $findings = [...$findings, ...$state['findings']];
                $repositoryErrors = [...$repositoryErrors, ...$state['repository_errors']];
                $repositoryRuns[] = $state['repository_run'];
            }
            self::checkpoint(
                $recorder,
                $runDirectory,
                $attemptedTargets,
                array_slice($targets, count($attemptedTargets)),
                $findings,
                $repositoryErrors,
                $repositoryRuns,
                $recorder->diagnostics(),
                $runWindow,
                $run,
            );
        };
        $checkpoint();

        $launch = static function (int $index) use (
            $targets,
            &$attemptedTargets,
            &$activeStates,
            &$active,
            &$sonnetQueued,
            $checkouts,
            $artifacts,
            $repositoryManager,
            $scanner,
            $verifier,
            $fixer,
            $evolution,
            $processRunner,
            $options,
            $recorder,
            $checkpoint,
            $staticSlots,
            $deterministicSlots,
            $sonnetSlots,
            $dockerSlots,
            $sonnetPlanner,
            $sonnetEnabled,
        ): void {
            $target = $targets[$index];
            $deterministicLimit = $deterministicSlots->limit();
            $sonnetLimit = $sonnetSlots?->limit() ?? 0;
            $workers = $deterministicLimit + $sonnetLimit;
            $lane = $sonnetEnabled && $index % $workers >= $deterministicLimit
                ? 'sonnet'
                : 'deterministic';
            if ($lane === 'sonnet' && $sonnetQueued >= 2 * $sonnetLimit) {
                $lane = 'deterministic';
                $recorder->event('repository.lane_overflow', [
                    'repository' => $target,
                    'from' => 'sonnet',
                    'to' => 'deterministic',
                ]);
            }
            if ($lane === 'sonnet') {
                $sonnetQueued++;
            }
            $attemptedTargets[] = $target;
            $active[$index] = async(static function () use (
                $index,
                $target,
                $lane,
                &$activeStates,
                &$sonnetQueued,
                $checkouts,
                $artifacts,
                $repositoryManager,
                $scanner,
                $verifier,
                $fixer,
                $evolution,
                $processRunner,
                $options,
                $recorder,
                $checkpoint,
                $staticSlots,
                $deterministicSlots,
                $sonnetSlots,
                $dockerSlots,
                $sonnetPlanner,
            ): array {
                /**
                 * @param array<string, mixed> $repositoryRun
                 * @param list<array<string, mixed>> $findings
                 * @param list<array<string, mixed>> $repositoryErrors
                 */
                $repositoryCheckpoint = static function (
                    array $repositoryRun,
                    array $findings,
                    array $repositoryErrors,
                ) use (
                    &$activeStates,
                    $index,
                    $checkpoint,
): void {
                    $activeStates[$index] = [
                        'repository_run' => $repositoryRun,
                        'findings' => $findings,
                        'repository_errors' => $repositoryErrors,
                    ];
                    $checkpoint();
                };
                try {
                    return self::runRepository(
                        $target,
                        $checkouts,
                        $artifacts,
                        $repositoryManager,
                        $scanner,
                        $verifier,
                        $fixer,
                        $evolution,
                        $processRunner,
                        $options,
                        $recorder,
                        $repositoryCheckpoint,
                        $lane,
                        $staticSlots,
                        $deterministicSlots,
                        $sonnetSlots,
                        $dockerSlots,
                        $sonnetPlanner,
                    );
                } finally {
                    self::removeCheckout($checkouts, $target, $recorder);
                    if ($lane === 'sonnet') {
                        $sonnetQueued--;
                    }
                }
            });
        };

        try {
            while ($next < count($targets) || $active !== []) {
                while ($next < count($targets)
                    && count($active) < $options->maxCheckouts
                    && !$deadlineReached
                    && !$resourceExhausted
                ) {
                    if (!$resources->hasDiskCapacity()) {
                        $resourceExhausted = true;
                        $recorder->event('run.resource_exhausted', [
                            'reason_code' => 'run/low-disk-space',
                            'minimum_free_disk_gb' => $options->minFreeDiskGb,
                        ]);
                        self::progress(
                            $options,
                            'free disk fell below ' . $options->minFreeDiskGb
                                . ' GiB; draining active repositories without admitting new work',
                        );
                        break;
                    }
                    if ($runWindow?->expired()) {
                        $deadlineReached = true;
                        $recorder->event('run.deadline_reached', ['reason_code' => 'run/deadline-reached']);
                        self::progress($options, 'run deadline reached');
                        break;
                    }
                    if ($runWindow?->admissionClosed()) {
                        if (!$drainingReported) {
                            $drainingReported = true;
                            $recorder->event('run.draining', [
                                'remaining_seconds' => $runWindow->remainingSeconds(),
                            ]);
                            self::progress(
                                $options,
                                'run draining; no new repositories will be admitted for the final '
                                    . $options->runDrainMinutes . ' minutes',
                            );
                        }
                        break;
                    }
                    $launch($next++);
                }
                if ($active === []) {
                    break;
                }
                foreach (Future::iterate($active) as $index => $future) {
                    $result = $future->await();
                    unset($active[$index], $activeStates[$index]);
                    $completed[$index] = $result;
                    $completedRepositories++;
                    $completedFindings += count($result['findings']);
                    $completedRepositoryFailures += count($result['repository_errors']);
                    foreach ($result['findings'] as $finding) {
                        $verification = is_array($finding['verification'] ?? null)
                            ? $finding['verification']
                            : [];
                        $fix = is_array($finding['fix'] ?? null) ? $finding['fix'] : [];
                        $completedExploits += ($verification['exploited'] ?? false) === true ? 1 : 0;
                        $completedFixes += ($fix['proven'] ?? false) === true ? 1 : 0;
                        $completedVerificationFailures += is_string($finding['diagnostic_id'] ?? null) ? 1 : 0;
                    }
                    $completedFailures = $completedRepositoryFailures + $completedVerificationFailures;
                    $summary = [
                        'repositories_completed' => $completedRepositories,
                        'repositories_total' => count($targets),
                        'repositories_active' => count($active),
                        'findings' => $completedFindings,
                        'exploits' => $completedExploits,
                        'proven_fixes' => $completedFixes,
                        'failures' => $completedFailures,
                        'repository_failures' => $completedRepositoryFailures,
                        'verification_failures' => $completedVerificationFailures,
                    ];
                    $recorder->event('run.progress_summary', $summary);
                    self::progress(
                        $options,
                        'progress repositories=' . $completedRepositories . '/' . count($targets)
                            . ' active=' . count($active)
                            . ' findings=' . $completedFindings
                            . ' exploits=' . $completedExploits
                            . ' fixes=' . $completedFixes
                            . ' failures=' . $completedFailures,
                    );
                    $deadlineReached = $deadlineReached || $result['deadline_reached'];
                    $checkpoint();
                    break;
                }
            }
        } catch (RunInterrupted $e) {
            $processRunner->stopAll($e->signal);
            awaitAll($active);
            $processRunner->stopAll($e->signal);
            throw $e;
        } finally {
            $resources->stop();
            $control->close();
        }

        ksort($completed);
        $findings = [];
        $repositoryErrors = [];
        $repositoryRuns = [];
        foreach ($completed as $result) {
            $findings = [...$findings, ...$result['findings']];
            $repositoryErrors = [...$repositoryErrors, ...$result['repository_errors']];
            $repositoryRuns[] = $result['repository_run'];
        }

        return [
            'attempted_targets' => $attemptedTargets,
            'findings' => $findings,
            'repository_errors' => $repositoryErrors,
            'repository_runs' => $repositoryRuns,
            'deadline_reached' => $deadlineReached,
            'resource_exhausted' => $resourceExhausted,
        ];
    }

    /**
     * @return array{
     *     repository_run: array<string, mixed>,
     *     findings: list<array<string, mixed>>,
     *     repository_errors: list<array<string, mixed>>,
     *     deadline_reached: bool
     * }
     * @param Closure(
     *     array<string, mixed>,
     *     list<array<string, mixed>>,
     *     list<array<string, mixed>>
     * ): void $checkpoint
     */
    private static function runRepository(
        string $target,
        string $checkouts,
        string $artifacts,
        RepositoryManager $repositoryManager,
        Scanner $scanner,
        Verifier $verifier,
        Fixer $fixer,
        EvolutionStore $evolution,
        ProcessRunner $processRunner,
        Options $options,
        RunRecorder $recorder,
        Closure $checkpoint,
        string $lane,
        AdjustableSemaphore $staticSlots,
        AdjustableSemaphore $deterministicSlots,
        ?AdjustableSemaphore $sonnetSlots,
        AdjustableSemaphore $dockerSlots,
        ?SonnetPlanner $sonnetPlanner,
    ): array {
        $repositoryStarted = microtime(true);
        $localTarget = RepositoryManager::isLocalTarget($target);
        /** @var array<string, mixed> $repositoryRun */
        $repositoryRun = [
            'target' => $target,
            'revision' => null,
            'status' => 'running',
            'duration_ms' => null,
            'declared_compose_allowed' => $localTarget,
            'lane' => $lane,
            'phases' => [],
            'diagnostic_ids' => [],
        ];
        /** @var list<array<string, mixed>> $findings */
        $findings = [];
        /** @var list<array<string, mixed>> $repositoryErrors */
        $repositoryErrors = [];
        /** @var array<string, array<string, int|string>> $phases */
        $phases = [];
        /** @var list<string> $diagnosticIds */
        $diagnosticIds = [];
        $phase = 'materialize';
        $phaseStarted = microtime(true);

        $recorder->event('repository.admitted', [
            'repository' => $target,
            'declared_compose_allowed' => $localTarget,
            'lane' => $lane,
        ]);
        $checkpoint($repositoryRun, $findings, $repositoryErrors);
        self::progress($options, 'materializing ' . $target);
        try {
            $staticLock = $staticSlots->acquire();
            try {
                $recorder->event('repository.materialize.started', ['repository' => $target]);
                $checkout = $repositoryManager->materialize($target, $checkouts, $options->outputDirectory);
                $revision = $repositoryManager->revision($checkout);
                $repositoryRun['revision'] = $revision;
                $phases['materialize'] = self::successfulPhase($phaseStarted);
                $repositoryRun['phases'] = $phases;
                $recorder->event('repository.materialize.finished', [
                    'repository' => $target,
                    'outcome' => 'success',
                    'duration_ms' => self::elapsedMilliseconds($phaseStarted),
                    'revision' => $revision,
                ]);
                $checkpoint($repositoryRun, $findings, $repositoryErrors);
                $recorder->progress(['repository' => $target, 'phase' => 'materialize', 'outcome' => 'success']);

                self::progress($options, 'scanning ' . $target);
                $phase = 'scan';
                $phaseStarted = microtime(true);
                $recorder->event('repository.scan.started', ['repository' => $target]);
                $scannedFindings = $scanner->scan($checkout);
                $phases['scan'] = self::successfulPhase($phaseStarted);
                $repositoryRun['phases'] = $phases;
                $recorder->event('repository.scan.finished', [
                    'repository' => $target,
                    'outcome' => 'success',
                    'duration_ms' => self::elapsedMilliseconds($phaseStarted),
                    'finding_count' => count($scannedFindings),
                ]);
                $checkpoint($repositoryRun, $findings, $repositoryErrors);
                $recorder->progress([
                    'repository' => $target,
                    'phase' => 'scan',
                    'outcome' => 'success',
                    'finding_count' => count($scannedFindings),
                ]);
            } finally {
                $staticLock->release();
            }

            $phase = 'verify';
            $phaseStarted = microtime(true);
            $findings = self::processFindings(
                $target,
                $checkout,
                $artifacts,
                $scannedFindings,
                $revision,
                $repositoryRun,
                $repositoryErrors,
                $verifier,
                $fixer,
                $evolution,
                $processRunner,
                $options,
                $recorder,
                $checkpoint,
                $localTarget,
                $lane,
                $deterministicSlots,
                $sonnetSlots,
                $dockerSlots,
                $sonnetPlanner,
            );
            $phases['verify'] = self::successfulPhase($phaseStarted);
            $repositoryRun['phases'] = $phases;
            $repositoryRun['status'] = 'completed';
            $repositoryRun['duration_ms'] = self::elapsedMilliseconds($repositoryStarted);
            $recorder->event('repository.completed', [
                'repository' => $target,
                'outcome' => 'success',
                'duration_ms' => self::elapsedMilliseconds($repositoryStarted),
                'finding_count' => count($scannedFindings),
            ]);
            $checkpoint($repositoryRun, $findings, $repositoryErrors);
        } catch (RunInterrupted $e) {
            throw $e;
        } catch (RunDeadlineReached) {
            $phases[$phase] = [
                'outcome' => 'deadline-reached',
                'duration_ms' => self::elapsedMilliseconds($phaseStarted),
            ];
            $repositoryRun['phases'] = $phases;
            $repositoryRun['status'] = 'deadline-reached';
            $repositoryRun['duration_ms'] = self::elapsedMilliseconds($repositoryStarted);
            $recorder->event('repository.deadline_reached', [
                'repository' => $target,
                'reason_code' => 'run/deadline-reached',
                'duration_ms' => self::elapsedMilliseconds($repositoryStarted),
            ]);
            $checkpoint($repositoryRun, $findings, $repositoryErrors);
            self::progress($options, 'run deadline reached while processing ' . $target);
            return [
                'repository_run' => $repositoryRun,
                'findings' => $findings,
                'repository_errors' => [],
                'deadline_reached' => true,
            ];
        } catch (Throwable $e) {
            $diagnostic = $recorder->diagnostic($e, 'repository/failed');
            $phases[$phase] = [
                'outcome' => 'failed',
                'duration_ms' => self::elapsedMilliseconds($phaseStarted),
                'reason_code' => 'repository/failed',
            ];
            $repositoryRun['phases'] = $phases;
            $repositoryRun['status'] = 'failed';
            $repositoryRun['duration_ms'] = self::elapsedMilliseconds($repositoryStarted);
            $diagnosticIds[] = $diagnostic['id'];
            $repositoryRun['diagnostic_ids'] = $diagnosticIds;
            $repositoryErrors[] = [
                'repository' => $target,
                'error' => $e->getMessage(),
                'reason_code' => 'repository/failed',
                'diagnostic_id' => $diagnostic['id'],
            ];
            $recorder->event('repository.failed', [
                'repository' => $target,
                'outcome' => 'failed',
                'reason_code' => 'repository/failed',
                'diagnostic_id' => $diagnostic['id'],
                'duration_ms' => self::elapsedMilliseconds($repositoryStarted),
            ]);
            $checkpoint($repositoryRun, $findings, $repositoryErrors);
            self::progress($options, 'repository failed: ' . $target . ': ' . $e->getMessage());
        }

        return [
            'repository_run' => $repositoryRun,
            'findings' => $findings,
            'repository_errors' => $repositoryErrors,
            'deadline_reached' => false,
        ];
    }

    private static function removeCheckout(
        string $checkouts,
        string $repository,
        RunRecorder $recorder,
    ): void {
        $checkout = RepositoryManager::checkoutPath($repository, $checkouts);
        if (!is_dir($checkout)) {
            return;
        }
        RepositoryManager::remove($checkout);
        $recorder->event('repository.checkout_removed', [
            'repository' => $repository,
        ]);
    }

    /**
     * @param list<array<string, mixed>> $scannedFindings
     * @param array<string, mixed> $repositoryRun
     * @param list<array<string, mixed>> $repositoryErrors
     * @param Closure(
     *     array<string, mixed>,
     *     list<array<string, mixed>>,
     *     list<array<string, mixed>>
     * ): void $checkpoint
     * @return list<array<string, mixed>>
     */
    private static function processFindings(
        string $target,
        string $checkout,
        string $artifacts,
        array $scannedFindings,
        ?string $revision,
        array $repositoryRun,
        array $repositoryErrors,
        Verifier $verifier,
        Fixer $fixer,
        EvolutionStore $evolution,
        ProcessRunner $processRunner,
        Options $options,
        RunRecorder $recorder,
        Closure $checkpoint,
        bool $localTarget,
        string $lane,
        AdjustableSemaphore $deterministicSlots,
        ?AdjustableSemaphore $sonnetSlots,
        AdjustableSemaphore $dockerSlots,
        ?SonnetPlanner $sonnetPlanner,
    ): array {
        $findings = [];
        $repositoryStackFailureDiagnostic = null;
        $laneLock = null;
        $dockerLock = null;
        try {
            $scannedFindings = $evolution->prioritize($scannedFindings);
            if (!$options->staticOnly && $scannedFindings !== []) {
                $laneLock = $lane === 'sonnet' && $sonnetSlots !== null
                    ? $sonnetSlots->acquire()
                    : $deterministicSlots->acquire();
                if ($lane === 'sonnet' && $sonnetPlanner !== null) {
                    $scannedFindings = $sonnetPlanner->plan(
                        $target,
                        $scannedFindings,
                        $artifacts . DIRECTORY_SEPARATOR . 'sonnet-' . hash('sha256', $target) . '.json',
                    );
                }
                $dockerLock = $dockerSlots->acquire();
            }
            foreach ($scannedFindings as $finding) {
                $fingerprint = is_string($finding['fingerprint'] ?? null) ? $finding['fingerprint'] : null;
                $recorder->event('finding.started', [
                    'repository' => $target,
                    'finding' => $fingerprint,
                    'family' => $finding['family'] ?? null,
                    'lane' => $lane,
                ]);
                $processed = self::processFinding(
                    $target,
                    $checkout,
                    $artifacts,
                    $finding,
                    $revision,
                    $verifier,
                    $fixer,
                    $processRunner,
                    $options,
                    $recorder,
                    $localTarget,
                    $repositoryStackFailureDiagnostic,
                );
                $verification = is_array($processed['verification'] ?? null)
                    ? $processed['verification']
                    : [];
                if (($verification['repository_stack_failure'] ?? false) === true
                    && is_string($processed['diagnostic_id'] ?? null)
                ) {
                    $repositoryStackFailureDiagnostic = $processed['diagnostic_id'];
                }
                $evolution->observe($processed);
                $findings[] = $processed;
                $recorder->event('finding.persisted', [
                    'repository' => $target,
                    'finding' => $fingerprint,
                    'lane' => $lane,
                ]);
                if (count($findings) === 1 || count($findings) % 10 === 0) {
                    $checkpoint($repositoryRun, $findings, $repositoryErrors);
                }
                $recorder->progress([
                    'repository' => $target,
                    'phase' => 'verify',
                    'finding' => $fingerprint,
                    'findings_persisted' => count($findings),
                    'lane' => $lane,
                ]);
            }
        } finally {
            $dockerLock?->release();
            $laneLock?->release();
        }
        return $findings;
    }

    /**
     * @param array<string, mixed> $finding
     * @return array<string, mixed>
     */
    private static function processFinding(
        string $repository,
        string $checkout,
        string $artifacts,
        array $finding,
        ?string $revision,
        Verifier $verifier,
        Fixer $fixer,
        ProcessRunner $processRunner,
        Options $options,
        RunRecorder $recorder,
        bool $allowDeclaredCompose,
        ?string $repositoryStackFailureDiagnostic,
    ): array {
        $finding['repository'] = $repository;
        if ($revision !== null) {
            $finding['revision'] = $revision;
        }
        $fingerprint = (string) ($finding['fingerprint'] ?? hash('sha256', $repository));
        $findingArtifacts = $artifacts . DIRECTORY_SEPARATOR . substr(hash('sha256', $repository), 0, 16)
            . DIRECTORY_SEPARATOR . $fingerprint;
        RepositoryManager::makeDirectory($findingArtifacts);

        if ($repositoryStackFailureDiagnostic !== null) {
            $finding['verification'] = [
                'exploited' => false,
                'causal_effect_observed' => false,
                'benign_control_passed' => false,
                'supported' => true,
                'skipped' => true,
                'reason' => 'repository-stack-unavailable',
                'reason_code' => 'verify/cached-repository-stack-failure',
                'diagnostic_id' => $repositoryStackFailureDiagnostic,
            ];
            $finding['fix'] = [
                'available' => false,
                'proven' => false,
                'reason' => 'verification-skipped',
            ];
            $recorder->event('finding.original_verification.skipped', [
                'repository' => $repository,
                'finding' => $fingerprint,
                'reason_code' => 'verify/cached-repository-stack-failure',
                'diagnostic_id' => $repositoryStackFailureDiagnostic,
            ]);
            return self::persistFinding($findingArtifacts, $finding);
        }

        $file = null;
        $original = null;
        try {
            $file = self::findingFile($checkout, $finding);
            $original = file_get_contents($file);
            if (!is_string($original)) {
                throw new RuntimeException('Could not read finding source file');
            }

            if ($options->staticOnly || ($finding['verification_supported'] ?? true) !== true) {
                $reason = $options->staticOnly
                    ? 'runtime-verification-disabled'
                    : (is_string($finding['verification_limit_reason'] ?? null)
                    ? $finding['verification_limit_reason']
                    : 'verification-not-supported');
                $finding['verification'] = [
                    'exploited' => false,
                    'causal_effect_observed' => false,
                    'benign_control_passed' => false,
                    'supported' => false,
                    'reason' => $reason,
                ];
                $finding['fix'] = [
                    'available' => false,
                    'proven' => false,
                    'reason' => $reason,
                ];
                return self::persistFinding($findingArtifacts, $finding);
            }

            $family = is_string($finding['family'] ?? null) ? $finding['family'] : 'finding';
            self::progress($options, 'verifying ' . $repository . ' ' . $family);
            $verificationStarted = microtime(true);
            $recorder->event('finding.original_verification.started', [
                'repository' => $repository,
                'finding' => $fingerprint,
            ]);
            $originalProof = $verifier->verify(
                $finding,
                $checkout,
                $findingArtifacts . '/original',
                $allowDeclaredCompose,
            );
            $recorder->event('finding.original_verification.finished', [
                'repository' => $repository,
                'finding' => $fingerprint,
                'outcome' => $originalProof['exploited'] === true ? 'exploited' : 'not-reproduced',
                'duration_ms' => self::elapsedMilliseconds($verificationStarted),
            ]);
            $originalProof['strategy'] = 'deterministic';
            if ($originalProof['exploited'] !== true && is_array($finding['sonnet_input'] ?? null)) {
                $sonnetFinding = $finding;
                $sonnetFinding['input'] = [
                    ...(is_array($finding['input'] ?? null) ? $finding['input'] : []),
                    ...$finding['sonnet_input'],
                ];
                $sonnetStarted = microtime(true);
                $recorder->event('finding.sonnet_verification.started', [
                    'repository' => $repository,
                    'finding' => $fingerprint,
                ]);
                $sonnetProof = $verifier->verify(
                    $sonnetFinding,
                    $checkout,
                    $findingArtifacts . '/sonnet',
                    $allowDeclaredCompose,
                );
                $sonnetProof['strategy'] = 'sonnet';
                $recorder->event('finding.sonnet_verification.finished', [
                    'repository' => $repository,
                    'finding' => $fingerprint,
                    'outcome' => $sonnetProof['exploited'] === true ? 'exploited' : 'not-reproduced',
                    'sink_reached' => $sonnetProof['attack_sink_reached'],
                    'duration_ms' => self::elapsedMilliseconds($sonnetStarted),
                ]);
                $finding['verification_attempts'] = [
                    'deterministic' => $originalProof,
                    'sonnet' => $sonnetProof,
                ];
                if ($sonnetProof['exploited'] === true
                    || ($sonnetProof['attack_sink_reached'] === true
                        && $originalProof['attack_sink_reached'] !== true)
                ) {
                    $finding['input'] = $sonnetFinding['input'];
                    $originalProof = $sonnetProof;
                }
            }
            $finding['verification'] = $originalProof;
            $finding['fix'] = [
                'available' => false,
                'proven' => false,
                'reason' => $originalProof['exploited'] === true ? 'no-compatible-operator' : 'not-exploited',
            ];

            if ($originalProof['exploited'] !== true || !$options->fix) {
                return self::persistFinding($findingArtifacts, $finding);
            }

            $candidate = $fixer->fix($finding, $original);
            if ($candidate === null) {
                return self::persistFinding($findingArtifacts, $finding);
            }

            $fixed = $candidate['code'];
            if (file_put_contents($file, $fixed) === false) {
                throw new RuntimeException('Could not apply candidate fix');
            }
            $lint = $processRunner->run([PHP_BINARY, '-l', $file], dirname($file), $options->verifyTimeout);
            if ($lint->exitCode !== 0) {
                file_put_contents($file, $original);
                $finding['fix'] = [
                    'available' => true,
                    'proven' => false,
                    'operator' => $candidate['operator'],
                    'reason' => 'lint-failed',
                    'lint' => trim($lint->stderr . "\n" . $lint->stdout),
                ];
                return self::persistFinding($findingArtifacts, $finding);
            }

            $verificationFinding = $finding;
            if (is_array($verificationFinding['input'] ?? null)) {
                $verificationFinding['input']['reproduced_attempt'] = $originalProof['attack_attempts'] - 1;
            }
            if (is_string($candidate['control_callable'] ?? null)
                && is_array($verificationFinding['input'] ?? null)
            ) {
                $verificationFinding['input']['control_callable'] = $candidate['control_callable'];
            }
            if (is_string($candidate['control_url'] ?? null)
                && is_array($verificationFinding['input'] ?? null)
            ) {
                $verificationFinding['input']['control_url'] = $candidate['control_url'];
            }
            $fixedProof = $verifier->verify(
                $verificationFinding,
                $checkout,
                $findingArtifacts . '/fixed',
                $allowDeclaredCompose,
            );
            if (file_put_contents($file, $original) === false) {
                throw new RuntimeException('Could not restore vulnerable source for the proof sandwich');
            }
            // Reproduce the exact original finding after restoring the source. Candidate-specific
            // controls are useful for proving the patch, but must not change the baseline evidence.
            $restoredProof = $verifier->verify(
                $finding,
                $checkout,
                $findingArtifacts . '/restored',
                $allowDeclaredCompose,
            );
            $proven = $fixedProof['exploited'] === false
                && $fixedProof['causal_effect_observed'] === false
                && $fixedProof['benign_control_passed'] === true
                && $restoredProof['exploited'] === true;

            if (file_put_contents($file, $original) === false) {
                throw new RuntimeException('Could not restore source after proving the candidate fix');
            }

            $relativeFile = $finding['file'] ?? null;
            if (!is_string($relativeFile)) {
                throw new RuntimeException('Finding source file is not a string');
            }
            $patch = self::diff($relativeFile, $original, $fixed);
            $patchPath = $findingArtifacts . DIRECTORY_SEPARATOR . 'fix.patch';
            if (file_put_contents($patchPath, $patch) === false) {
                throw new RuntimeException('Could not write fix patch');
            }
            $finding['fix'] = [
                'available' => true,
                'proven' => $proven,
                'operator' => $candidate['operator'],
                'patch' => $patch,
                'patch_path' => $patchPath,
                'lint_passed' => true,
                'attack_blocked' => $fixedProof['causal_effect_observed'] === false,
                'benign_control_passed' => $fixedProof['benign_control_passed'],
                'restored_reproduction' => $restoredProof['exploited'],
                'fixed_verification' => $fixedProof,
            ];

            return self::persistFinding($findingArtifacts, $finding);
        } catch (RunDeadlineReached|RunInterrupted $e) {
            if ($file !== null && $original !== null) {
                file_put_contents($file, $original);
            }
            throw $e;
        } catch (Throwable $e) {
            $diagnostic = $recorder->diagnostic($e, 'verify/failed');
            $finding['diagnostic_id'] = $diagnostic['id'];
            if (str_starts_with($e->getMessage(), 'operational-failure:')) {
                $reason = self::boundedMessage($e->getMessage());
                $finding['verification'] = [
                    'exploited' => false,
                    'causal_effect_observed' => false,
                    'benign_control_passed' => false,
                    'supported' => true,
                    'operational_failure' => true,
                    'repository_stack_failure' => $e instanceof RepositoryStackUnavailable,
                    'reason' => $reason,
                    'reason_code' => 'verify/operational-failure',
                ];
                $finding['fix'] = [
                    'available' => false,
                    'proven' => false,
                    'reason' => 'verification-operational-failure',
                ];
            } else {
                $finding['error'] = self::boundedMessage($e->getMessage());
            }
            return self::persistFinding($findingArtifacts, $finding);
        }
    }

    /** @psalm-pure */
    private static function boundedMessage(string $message): string
    {
        if (strlen($message) <= 4_000) {
            return $message;
        }

        return substr($message, 0, 2_000) . '\n… [truncated; see diagnostic] …\n' . substr($message, -1_900);
    }

    /**
     * @param array<string, mixed> $finding
     * @psalm-taint-escape file
     */
    private static function findingFile(string $checkout, array $finding): string
    {
        $relative = $finding['file'] ?? null;
        if (!is_string($relative) || $relative === '') {
            throw new RuntimeException('Finding does not contain a source file');
        }
        $root = realpath($checkout);
        $file = realpath($checkout . DIRECTORY_SEPARATOR . $relative);
        if ($root === false || $file === false || !str_starts_with($file, $root . DIRECTORY_SEPARATOR)) {
            throw new RuntimeException('Finding source escaped the repository checkout');
        }

        return $file;
    }

    /**
     * @param array<string, mixed> $finding
     * @return array<string, mixed>
     */
    private static function persistFinding(string $directory, array $finding): array
    {
        $json = json_encode(
            $finding,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR,
        ) . PHP_EOL;
        file_put_contents($directory . DIRECTORY_SEPARATOR . 'finding.json', $json);
        return $finding;
    }

    private static function diff(string $path, string $original, string $fixed): string
    {
        return (new Differ(new StrictUnifiedDiffOutputBuilder([
            'fromFile' => 'a/' . $path,
            'toFile' => 'b/' . $path,
        ])))->diff($original, $fixed);
    }

    /**
     * @param list<string> $targets
     * @param list<string> $notAdmittedTargets
     * @param list<array<string, mixed>> $findings
     * @param list<array<string, mixed>> $repositoryErrors
     * @param list<array<string, mixed>> $repositoryRuns
     * @param list<array<string, mixed>> $diagnostics
     * @param array<string, mixed> $run
     * @return array<string, mixed>
     */
    private static function document(
        string $runDirectory,
        array $targets,
        array $notAdmittedTargets,
        array $findings,
        array $repositoryErrors,
        ?RunWindow $runWindow,
        string $status,
        array $repositoryRuns,
        array $diagnostics,
        array $run,
    ): array {
        $families = array_count_values(array_map(
            static fn(array $finding): string => (string) ($finding['family'] ?? 'unknown'),
            $findings,
        ));
        $exploited = count(array_filter(
            $findings,
            static fn(array $finding): bool => ($finding['verification']['exploited'] ?? false) === true,
        ));
        $fixed = count(array_filter(
            $findings,
            static fn(array $finding): bool => ($finding['fix']['proven'] ?? false) === true,
        ));
        $operationalFailures = count(array_filter(
            $findings,
            static fn(array $finding): bool => ($finding['verification']['operational_failure'] ?? false) === true,
        ));
        $verificationFailures = count(array_filter(
            $findings,
            static fn(array $finding): bool => is_string($finding['diagnostic_id'] ?? null),
        ));

        $document = [
            'schema' => 'psalm-online/v1',
            'status' => $status,
            'artifacts' => $runDirectory,
            'run' => $run,
            'repositories' => $targets,
            'not_admitted_repositories' => $notAdmittedTargets,
            'repository_runs' => $repositoryRuns,
            'summary' => [
                'repositories' => count($targets),
                'not_admitted_repositories' => count($notAdmittedTargets),
                'static_findings' => count($findings),
                'exploited' => $exploited,
                'proven_fixes' => $fixed,
                'operational_failures' => $operationalFailures,
                'verification_failures' => $verificationFailures,
                'repository_failures' => count($repositoryErrors),
                'families' => $families,
            ],
            'repository_errors' => $repositoryErrors,
            'findings' => $findings,
            'diagnostics' => $diagnostics,
            'stats' => [
                'repositories_completed' => count(array_filter(
                    $repositoryRuns,
                    static fn(array $repository): bool => ($repository['status'] ?? null) === 'completed',
                )),
                'repositories_failed' => count(array_filter(
                    $repositoryRuns,
                    static fn(array $repository): bool => ($repository['status'] ?? null) === 'failed',
                )),
            ],
        ];
        if ($runWindow !== null) {
            $document['run_window'] = $runWindow->metadata();
        }

        return $document;
    }

    /**
     * @param list<string> $targets
     * @param list<string> $notAdmittedTargets
     * @param list<array<string, mixed>> $findings
     * @param list<array<string, mixed>> $repositoryErrors
     * @param list<array<string, mixed>> $repositoryRuns
     * @param list<array<string, mixed>> $diagnostics
     * @param array<string, mixed> $run
     */
    private static function checkpoint(
        RunRecorder $recorder,
        string $runDirectory,
        array $targets,
        array $notAdmittedTargets,
        array $findings,
        array $repositoryErrors,
        array $repositoryRuns,
        array $diagnostics,
        ?RunWindow $runWindow,
        array $run,
    ): void {
        $run['duration_ms'] = $recorder->elapsedMilliseconds();
        $recorder->checkpoint(self::document(
            $runDirectory,
            $targets,
            $notAdmittedTargets,
            $findings,
            $repositoryErrors,
            $runWindow,
            'running',
            $repositoryRuns,
            $diagnostics,
            $run,
        ));
    }

    /** @return array{outcome: 'success', duration_ms: int} */
    private static function successfulPhase(float $started): array
    {
        return ['outcome' => 'success', 'duration_ms' => self::elapsedMilliseconds($started)];
    }

    private static function elapsedMilliseconds(float $started): int
    {
        return (int) ((microtime(true) - $started) * 1_000.0);
    }

    /**
     * @return array<string, int|string|bool|null>
     * @psalm-capabilities read-props
     */
    private static function configuration(Options $options): array
    {
        return [
            'since' => $options->since,
            'limit' => $options->limit,
            'scan_timeout_seconds' => $options->scanTimeout,
            'build_timeout_seconds' => $options->buildTimeout,
            'verify_timeout_seconds' => $options->verifyTimeout,
            'static_parallel' => $options->staticParallel,
            'parallel_deterministic' => $options->parallelDeterministic,
            'parallel_sonnet' => $options->parallelSonnet,
            'parallel_docker' => $options->parallelDocker,
            'max_checkouts' => $options->maxCheckouts,
            'minimum_free_disk_gb' => $options->minFreeDiskGb,
            'sonnet_model' => $options->sonnetModel,
            'sonnet_timeout_seconds' => $options->sonnetTimeout,
            'sonnet_explicit_targets' => $options->sonnetExplicitTargets,
            'run_minutes' => $options->runMinutes,
            'run_drain_minutes' => $options->runDrainMinutes,
            'static_only' => $options->staticOnly,
            'fix' => $options->fix,
            'satori_sync' => $options->satoriSync,
        ];
    }

    /** @return array{name: 'psalm', version: string, commit: string|null} */
    private static function toolMetadata(string $psalm, ProcessRunner $processRunner): array
    {
        $commit = getenv('PSALM_ONLINE_COMMIT');
        if (!is_string($commit) || preg_match('/^[0-9a-f]{40}$/', $commit) !== 1) {
            try {
                $directory = dirname($psalm);
                $result = $processRunner->run(
                    ['git', '-c', 'safe.directory=' . $directory, 'rev-parse', 'HEAD'],
                    $directory,
                    30,
                );
                $candidate = trim($result->stdout);
                $commit = $result->exitCode === 0 && preg_match('/^[0-9a-f]{40}$/', $candidate) === 1
                    ? $candidate
                    : null;
            } catch (Throwable) {
                $commit = null;
            }
        }
        return [
            'name' => 'psalm',
            'version' => defined('PSALM_VERSION') ? PSALM_VERSION : 'unknown',
            'commit' => $commit,
        ];
    }

    private static function progress(Options $options, string $message): void
    {
        if ($options->progress) {
            fwrite(STDERR, '[psalm online][' . gmdate('Y-m-d\TH:i:s\Z') . '] ' . $message . PHP_EOL);
        }
    }

    /**
     * @param array<int, string> $argv
     * @psalm-taint-escape file
     * @psalm-taint-escape shell
     */
    private static function psalmExecutable(array $argv): string
    {
        $psalm = realpath($argv[0] ?? '');
        if ($psalm === false) {
            $psalm = $argv[0] ?? 'psalm';
        }
        if (!is_file($psalm)) {
            throw new RuntimeException('Could not locate the Psalm executable');
        }

        return $psalm;
    }

    /** @psalm-pure */
    private static function help(): string
    {
        return <<<'HELP'
Usage: psalm online [options]

Discover or select PHP repositories, run Psalm security analysis, reproduce supported findings with causal runtime
evidence, synthesize typed fixes, and prove those fixes with an exploit/fix/restore verification sandwich.

Options:
  --repo=PATH|OWNER/REPO   Analyze a local repository or GitHub repository (repeatable)
  --repos-file=FILE        Read repository targets one per line
  --since=72h              Discovery window when no repositories are supplied (default: 24h)
  --discovery-slices=N     Split discovery into equal time ranges to avoid GitHub's 1,000-result cap (default: 1)
  --limit=20               Maximum repositories (default: 20)
  --out=DIR                Durable private output root (default: ./runs/psalm-online)
  --scan-timeout=SECONDS   Timeout for each static scan (default: 300)
  --build-timeout=SECONDS  Timeout for building the repository's real stack (default: 600)
  --verify-timeout=SECONDS Timeout for each runtime action (default: 30)
  --static-parallel=N      Concurrent one-thread Psalm scans (default: 2)
  --parallel-deterministic=N  Deterministic verification lanes (default: 10)
  --parallel-sonnet=N      Sonnet-assisted verification lanes; 0 disables them (default: 2)
  --parallel-docker=N      Shared verification-session ceiling (default: 12)
  --max-checkouts=N        Admitted repositories in flight (default: 24)
  --min-free-disk-gb=N     Drain without new admissions below this free space (default: 50)
  --sonnet-model=MODEL     Claude model used only for ranking/request hints (default: claude-sonnet-5-5)
  --sonnet-timeout=SECONDS Timeout for one ranking request (default: 120)
  --sonnet-explicit-targets  Allow Sonnet to receive source from explicitly supplied targets
  --run-minutes=MINUTES    Bound the complete run to this many minutes
  --run-drain-minutes=MIN  Stop admitting repositories this long before the deadline (default: 15)
  --static-only            Emit the v1 security report without executing repository code
  --no-fix                 Verify findings without synthesizing fixes
  --satori-sync            Create private Satori issues for verified exploits
  --satori-cli=COMMAND     Satori CLI executable (default: satori-v2)
  --satori-profile=NAME    Satori credential profile (default: CLI/default environment)
  --no-progress            Emit only the final psalm-online/v1 JSON document
  -h, --help               Show this help

Supported verified families include command and PHP code execution, local file inclusion, path traversal, SSRF,
SQL and NoSQL injection, cross-site scripting, unsafe deserialization, and attacker-controlled callables.
HELP;
    }
}
