<?php

declare(strict_types=1);

namespace Psalm\Internal\Cli;

use Amp\CancelledException;
use Amp\Future;
use Amp\TimeoutCancellation;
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
use Psalm\Internal\Online\VerificationPriority;
use Psalm\Internal\Online\Verifier;
use RuntimeException;
use SebastianBergmann\Diff\Differ;
use SebastianBergmann\Diff\Output\StrictUnifiedDiffOutputBuilder;
use SplPriorityQueue;
use Throwable;

use function Amp\Future\awaitAll;
use function Amp\async;
use function array_count_values;
use function array_filter;
use function array_map;
use function array_slice;
use function array_sum;
use function array_values;
use function basename;
use function bin2hex;
use function chmod;
use function count;
use function defined;
use function dirname;
use function file_exists;
use function file_get_contents;
use function file_put_contents;
use function fwrite;
use function getenv;
use function gmdate;
use function hash;
use function is_array;
use function is_dir;
use function is_file;
use function is_int;
use function is_string;
use function json_decode;
use function json_encode;
use function ksort;
use function max;
use function microtime;
use function preg_match;
use function random_bytes;
use function realpath;
use function rename;
use function str_replace;
use function str_starts_with;
use function strlen;
use function substr;
use function trim;
use function unlink;

use const DIRECTORY_SEPARATOR;
use const JSON_INVALID_UTF8_SUBSTITUTE;
use const JSON_PRETTY_PRINT;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const PHP_BINARY;
use const PHP_EOL;
use const PSALM_VERSION;
use const STDERR;

/**
 * @internal
 * @psalm-type RepositoryResult = array{
 *     repository_run: array<string, mixed>,
 *     findings: list<array<string, mixed>>,
 *     repository_errors: list<array<string, mixed>>,
 *     deadline_reached: bool,
 *     verification_job?: null|VerificationJob
 * }
 * @psalm-type VerificationJob = array{
 *     index: int,
 *     target: string,
 *     lane: 'deterministic'|'sonnet',
 *     local_target: bool,
 *     revision: null|string,
 *     candidate_artifact: string,
 *     priority: int,
 *     repository_run: array<string, mixed>,
 *     repository_errors: list<array<string, mixed>>,
 *     repository_started: float
 * }
 * @psalm-type StageResult = array{
 *     stage: 'scan'|'verify',
 *     index: int,
 *     lane: 'deterministic'|'sonnet',
 *     result: RepositoryResult
 * }
 */
final class Online
{
    private const MAX_DYNAMIC_FINDINGS_PER_REPOSITORY = 8;
    private const MAX_DYNAMIC_FINDINGS_PER_PRODUCTIVE_REPOSITORY = 24;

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
            $verifier = new Verifier($stackLauncher, $options->verifyTimeout, $processRunner->cancellation());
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
            $recorder?->interrupt($e->signal);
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
        /** @var array<int, RepositoryResult> $completed */
        $completed = [];
        /** @var array<int, array{repository_run: array<string, mixed>, findings: list<array<string, mixed>>, repository_errors: list<array<string, mixed>>}> $activeStates */
        $activeStates = [];
        /** @var array<string, Future<StageResult>> $active */
        $active = [];
        /** @var array{deterministic: SplPriorityQueue<int, VerificationJob>, sonnet: SplPriorityQueue<int, VerificationJob>} $verificationQueues */
        $verificationQueues = [
            'deterministic' => new SplPriorityQueue(),
            'sonnet' => new SplPriorityQueue(),
        ];
        foreach ($verificationQueues as $queue) {
            $queue->setExtractFlags(SplPriorityQueue::EXTR_DATA);
        }
        $attemptedTargets = [];
        $deadlineReached = false;
        $resourceExhausted = false;
        $admissionClosed = false;
        $drainingReported = false;
        $next = 0;
        $scanActive = 0;
        $verificationActive = ['deterministic' => 0, 'sonnet' => 0];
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
        $checkoutSlots = new AdjustableSemaphore(max(1, $options->maxCheckouts));
        $semaphores = [
            'static' => $staticSlots,
            'deterministic' => $deterministicSlots,
            'docker' => $dockerSlots,
        ];
        if ($sonnetSlots !== null) {
            $semaphores['sonnet'] = $sonnetSlots;
        }
        $interruptibleSemaphores = [...$semaphores, 'checkouts' => $checkoutSlots];
        $recorder->installFailureHandlers(
            static function (int $signal) use ($processRunner, $interruptibleSemaphores): void {
                $processRunner->stopAll($signal);
                foreach ($interruptibleSemaphores as $semaphore) {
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
        $lastCheckpointAt = 0.0;
        $checkpoint = static function (bool $force = false) use (
            &$activeStates,
            &$completed,
            &$attemptedTargets,
            &$lastCheckpointAt,
            $targets,
            $recorder,
            $runDirectory,
            $runWindow,
            $run,
        ): void {
            $now = microtime(true);
            if (!$force && $now - $lastCheckpointAt < 5.0) {
                return;
            }
            $lastCheckpointAt = $now;
            $states = $completed;
            foreach ($activeStates as $index => $state) {
                $states[$index] = [...$state, 'deadline_reached' => false];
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
        $checkpoint(true);

        /** @return Closure(array<string, mixed>, list<array<string, mixed>>, list<array<string, mixed>>): void */
        $checkpointFor = static function (int $index) use (&$activeStates, $checkpoint): Closure {
            return static function (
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
        };

        $launchScan = static function (int $index) use (
            $targets,
            &$attemptedTargets,
            &$active,
            &$scanActive,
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
            $checkpointFor,
            $staticSlots,
            $deterministicSlots,
            $sonnetSlots,
            $dockerSlots,
            $checkoutSlots,
            $sonnetPlanner,
            $sonnetEnabled,
        ): void {
            $target = $targets[$index];
            $deterministicLimit = $deterministicSlots->limit();
            $sonnetLimit = $sonnetSlots?->limit() ?? 0;
            $workers = max(1, $deterministicLimit + $sonnetLimit);
            $lane = $sonnetEnabled && $index % $workers >= $deterministicLimit
                ? 'sonnet'
                : 'deterministic';
            $attemptedTargets[] = $target;
            $scanActive++;
            $active['scan:' . $index] = async(static function () use (
                $index,
                $target,
                $lane,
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
                $checkpointFor,
                $staticSlots,
                $deterministicSlots,
                $sonnetSlots,
                $dockerSlots,
                $checkoutSlots,
                $sonnetPlanner,
            ): array {
                $repositoryCheckpoint = $checkpointFor($index);
                if ($options->staticOnly) {
                    try {
                        $result = self::runRepository(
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
                    }
                } else {
                    $result = self::scanRepository(
                        $index,
                        $target,
                        $lane,
                        $checkouts,
                        $artifacts,
                        $repositoryManager,
                        $scanner,
                        $options,
                        $recorder,
                        $repositoryCheckpoint,
                        $staticSlots,
                        $checkoutSlots,
                    );
                }
                return ['stage' => 'scan', 'index' => $index, 'lane' => $lane, 'result' => $result];
            });
        };

        /** @param VerificationJob $job */
        $launchVerification = static function (array $job) use (
            &$active,
            &$verificationActive,
            $checkouts,
            $artifacts,
            $repositoryManager,
            $verifier,
            $fixer,
            $evolution,
            $processRunner,
            $options,
            $recorder,
            $checkpointFor,
            $deterministicSlots,
            $sonnetSlots,
            $dockerSlots,
            $checkoutSlots,
            $sonnetPlanner,
        ): void {
            $index = $job['index'];
            $lane = $job['lane'] === 'sonnet' ? 'sonnet' : 'deterministic';
            $verificationActive[$lane]++;
            $active['verify:' . $index] = async(static function () use (
                $index,
                $lane,
                $job,
                $checkouts,
                $artifacts,
                $repositoryManager,
                $verifier,
                $fixer,
                $evolution,
                $processRunner,
                $options,
                $recorder,
                $checkpointFor,
                $deterministicSlots,
                $sonnetSlots,
                $dockerSlots,
                $checkoutSlots,
                $sonnetPlanner,
            ): array {
                $result = self::verifyRepository(
                    $job,
                    $checkouts,
                    $artifacts,
                    $repositoryManager,
                    $verifier,
                    $fixer,
                    $evolution,
                    $processRunner,
                    $options,
                    $recorder,
                    $checkpointFor($index),
                    $deterministicSlots,
                    $sonnetSlots,
                    $dockerSlots,
                    $checkoutSlots,
                    $sonnetPlanner,
                );
                return ['stage' => 'verify', 'index' => $index, 'lane' => $lane, 'result' => $result];
            });
        };

        /** @param RepositoryResult $result */
        $complete = static function (
            int $index,
            array $result,
        ) use (
            &$completed,
            &$activeStates,
            &$completedRepositories,
            &$completedFindings,
            &$completedExploits,
            &$completedFixes,
            &$completedRepositoryFailures,
            &$completedVerificationFailures,
            &$deadlineReached,
            &$scanActive,
            &$verificationActive,
            $verificationQueues,
            $targets,
            $recorder,
            $options,
            $checkpoint,
        ): void {
            unset($activeStates[$index]);
            $completed[$index] = $result;
            $completedRepositories++;
            $completedFindings += count($result['findings']);
            $completedRepositoryFailures += count($result['repository_errors']);
            foreach ($result['findings'] as $finding) {
                $verification = is_array($finding['verification'] ?? null) ? $finding['verification'] : [];
                $fix = is_array($finding['fix'] ?? null) ? $finding['fix'] : [];
                $completedExploits += ($verification['exploited'] ?? false) === true ? 1 : 0;
                $completedFixes += ($fix['proven'] ?? false) === true ? 1 : 0;
                $completedVerificationFailures += is_string($finding['diagnostic_id'] ?? null) ? 1 : 0;
            }
            $completedFailures = $completedRepositoryFailures + $completedVerificationFailures;
            $verificationQueued = $verificationQueues['deterministic']->count()
                + $verificationQueues['sonnet']->count();
            $recorder->event('run.progress_summary', [
                'repositories_completed' => $completedRepositories,
                'repositories_total' => count($targets),
                'repositories_active' => $scanActive + array_sum($verificationActive),
                'repositories_scanning' => $scanActive,
                'repositories_verifying' => array_sum($verificationActive),
                'verification_queued' => $verificationQueued,
                'findings' => $completedFindings,
                'exploits' => $completedExploits,
                'proven_fixes' => $completedFixes,
                'failures' => $completedFailures,
                'repository_failures' => $completedRepositoryFailures,
                'verification_failures' => $completedVerificationFailures,
            ]);
            self::progress(
                $options,
                'progress repositories=' . $completedRepositories . '/' . count($targets)
                    . ' scanning=' . $scanActive
                    . ' verify-queued=' . $verificationQueued
                    . ' verifying=' . array_sum($verificationActive)
                    . ' findings=' . $completedFindings
                    . ' exploits=' . $completedExploits
                    . ' fixes=' . $completedFixes
                    . ' failures=' . $completedFailures,
            );
            $deadlineReached = $deadlineReached || $result['deadline_reached'];
            $checkpoint();
        };

        /** @param StageResult $stage */
        $consumeStage = static function (
            string $key,
            array $stage,
        ) use (
            &$active,
            &$scanActive,
            &$verificationActive,
            &$deadlineReached,
            &$admissionClosed,
            $verificationQueues,
            $complete,
            $recorder,
        ): void {
            unset($active[$key]);
            $index = $stage['index'];
            $lane = $stage['lane'];
            $result = $stage['result'];
            if ($stage['stage'] === 'scan') {
                $scanActive--;
                $job = is_array($result['verification_job'] ?? null)
                    ? $result['verification_job']
                    : null;
                if ($job === null) {
                    $complete($index, $result);
                } else {
                    $priority = $job['priority'] * 100_000 - $index;
                    $verificationQueues[$lane]->insert($job, $priority);
                    $recorder->event('run.verification_queue', [
                        'repository' => $job['target'],
                        'lane' => $lane,
                        'queued' => $verificationQueues['deterministic']->count()
                            + $verificationQueues['sonnet']->count(),
                    ]);
                }
            } else {
                $verificationActive[$lane]--;
                $complete($index, $result);
            }
            if ($result['deadline_reached']) {
                $deadlineReached = true;
                $admissionClosed = true;
            }
        };

        try {
            while (!$admissionClosed
                || $active !== []
                || !$verificationQueues['deterministic']->isEmpty()
                || !$verificationQueues['sonnet']->isEmpty()
            ) {
                while (!$admissionClosed && $next < count($targets) && $scanActive < $options->maxCheckouts) {
                    if (!$resources->hasDiskCapacity()) {
                        $resourceExhausted = true;
                        $admissionClosed = true;
                        $recorder->event('run.resource_exhausted', [
                            'reason_code' => 'run/low-disk-space',
                            'minimum_free_disk_gb' => $options->minFreeDiskGb,
                        ]);
                        self::progress(
                            $options,
                            'free disk fell below ' . $options->minFreeDiskGb
                                . ' GiB; draining queued verification without admitting new repositories',
                        );
                        break;
                    }
                    if ($runWindow?->expired()) {
                        $deadlineReached = true;
                        $admissionClosed = true;
                        $recorder->event('run.deadline_reached', ['reason_code' => 'run/deadline-reached']);
                        self::progress($options, 'run deadline reached');
                        break;
                    }
                    if ($runWindow?->admissionClosed()) {
                        $admissionClosed = true;
                        if (!$drainingReported) {
                            $drainingReported = true;
                            $recorder->event('run.draining', [
                                'remaining_seconds' => $runWindow->remainingSeconds(),
                            ]);
                            self::progress(
                                $options,
                                'run draining; no new repositories will be scanned for the final '
                                    . $options->runDrainMinutes . ' minutes',
                            );
                        }
                        break;
                    }
                    $launchScan($next++);
                }
                if ($next >= count($targets)) {
                    $admissionClosed = true;
                }

                if (!$deadlineReached) {
                    foreach (['deterministic', 'sonnet'] as $lane) {
                        $limit = $lane === 'sonnet' ? ($sonnetSlots?->limit() ?? 0) : $deterministicSlots->limit();
                        while ($verificationActive[$lane] < $limit && !$verificationQueues[$lane]->isEmpty()) {
                            $launchVerification($verificationQueues[$lane]->extract());
                        }
                    }
                }

                if ($active === []) {
                    if ($deadlineReached) {
                        foreach (['deterministic', 'sonnet'] as $lane) {
                            while (!$verificationQueues[$lane]->isEmpty()) {
                                $job = $verificationQueues[$lane]->extract();
                                $index = $job['index'];
                                $complete($index, self::deferredVerification($job, $recorder));
                            }
                        }
                    }
                    break;
                }

                $waitCancellation = $runWindow === null
                    ? null
                    : new TimeoutCancellation(max(0.001, $runWindow->remainingSeconds()));
                try {
                    foreach (Future::iterate($active, $waitCancellation) as $key => $future) {
                        $consumeStage($key, $future->await());
                        break;
                    }
                } catch (CancelledException $e) {
                    if ($runWindow === null || !$runWindow->expired()) {
                        throw $e;
                    }
                    $deadlineReached = true;
                    $recorder->event('run.deadline_reached', ['reason_code' => 'run/deadline-reached']);
                    self::progress($options, 'run deadline reached; stopping active work');
                    $processRunner->stopForDeadline();
                    foreach ($interruptibleSemaphores as $semaphore) {
                        $semaphore->stopForDeadline();
                    }
                    foreach (Future::iterate($active) as $key => $future) {
                        try {
                            $consumeStage($key, $future->await());
                        } catch (Throwable $stageFailure) {
                            unset($active[$key]);
                            $recorder->event('run.deadline_stage_failed', [
                                'stage' => $key,
                                'error_class' => $stageFailure::class,
                            ]);
                        }
                    }
                    $scanActive = 0;
                    $verificationActive = ['deterministic' => 0, 'sonnet' => 0];
                    $recorder->event('run.deadline_active_stopped', [
                        'scanning' => $scanActive,
                        'verifying' => array_sum($verificationActive),
                    ]);
                    foreach (['deterministic', 'sonnet'] as $lane) {
                        while (!$verificationQueues[$lane]->isEmpty()) {
                            $job = $verificationQueues[$lane]->extract();
                            $complete($job['index'], self::deferredVerification($job, $recorder));
                        }
                    }
                    foreach ($activeStates as $index => $state) {
                        $repositoryRun = $state['repository_run'];
                        $repositoryRun['status'] = 'deadline-reached';
                        if (($state['repository_run']['status'] ?? null) !== 'deadline-reached') {
                            $recorder->event('repository.deadline_reached', [
                                'repository' => $targets[$index],
                                'reason_code' => 'run/deadline-reached',
                            ]);
                        }
                        $complete($index, [
                            'repository_run' => $repositoryRun,
                            'findings' => $state['findings'],
                            'repository_errors' => $state['repository_errors'],
                            'deadline_reached' => true,
                            'verification_job' => null,
                        ]);
                    }
                    $active = [];
                    break;
                }
            }
        } catch (RunInterrupted $e) {
            $processRunner->stopAll($e->signal);
            try {
                awaitAll($active, new TimeoutCancellation(10));
            } catch (Throwable $drainFailure) {
                $recorder->event('run.interrupt_drain_incomplete', [
                    'active_stages' => count($active),
                    'error_class' => $drainFailure::class,
                ]);
            }
            $processRunner->stopAll($e->signal);
            $checkpoint(true);
            $recorder->interrupt($e->signal);
            throw $e;
        } finally {
            $resources->stop();
            $control->close();
        }

        $checkpoint(true);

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
     * @param 'deterministic'|'sonnet' $lane
     * @param Closure(array<string, mixed>, list<array<string, mixed>>, list<array<string, mixed>>): void $checkpoint
     * @return RepositoryResult
     */
    private static function scanRepository(
        int $index,
        string $target,
        string $lane,
        string $checkouts,
        string $artifacts,
        RepositoryManager $repositoryManager,
        Scanner $scanner,
        Options $options,
        RunRecorder $recorder,
        Closure $checkpoint,
        AdjustableSemaphore $staticSlots,
        AdjustableSemaphore $checkoutSlots,
    ): array {
        $repositoryStarted = microtime(true);
        $localTarget = RepositoryManager::isLocalTarget($target);
        $repositoryRun = [
            'target' => $target,
            'revision' => null,
            'status' => 'scanning',
            'duration_ms' => null,
            'declared_compose_allowed' => $localTarget,
            'lane' => $lane,
            'phases' => [],
            'diagnostic_ids' => [],
            'candidate_count' => 0,
            'candidate_families' => [],
        ];
        $findings = [];
        $repositoryErrors = [];
        $phases = [];
        $phase = 'materialize';
        $phaseStarted = microtime(true);
        $staticLock = null;
        $checkoutLock = null;

        $recorder->event('repository.admitted', [
            'repository' => $target,
            'declared_compose_allowed' => $localTarget,
            'lane' => $lane,
        ]);
        $checkpoint($repositoryRun, $findings, $repositoryErrors);
        try {
            $staticLock = $staticSlots->acquire();
            $checkoutLock = $checkoutSlots->acquire();
            self::progress($options, 'materializing ' . $target);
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

            self::progress($options, 'scanning ' . $target);
            $phase = 'scan';
            $phaseStarted = microtime(true);
            $recorder->event('repository.scan.started', ['repository' => $target]);
            $scannedFindings = $scanner->scan($checkout);
            $phases['scan'] = self::successfulPhase($phaseStarted);
            $repositoryRun['phases'] = $phases;
            $repositoryRun['candidate_count'] = count($scannedFindings);
            $repositoryRun['candidate_families'] = self::countCandidateFamilies($scannedFindings);
            $recorder->event('repository.scan.finished', [
                'repository' => $target,
                'outcome' => 'success',
                'duration_ms' => self::elapsedMilliseconds($phaseStarted),
                'finding_count' => count($scannedFindings),
            ]);
            $recorder->progress([
                'repository' => $target,
                'phase' => 'scan',
                'outcome' => 'success',
                'finding_count' => count($scannedFindings),
            ]);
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
            return [
                'repository_run' => $repositoryRun,
                'findings' => [],
                'repository_errors' => [],
                'deadline_reached' => true,
                'verification_job' => null,
            ];
        } catch (Throwable $e) {
            return self::failedRepository(
                $e,
                $target,
                $repositoryStarted,
                $phase,
                $phaseStarted,
                $phases,
                $repositoryRun,
                $repositoryErrors,
                $recorder,
                $checkpoint,
                $options,
            );
        } finally {
            self::removeCheckout($checkouts, $target, $recorder);
            $checkoutLock?->release();
            $staticLock?->release();
        }

        if ($scannedFindings === []) {
            $repositoryRun['status'] = 'completed';
            $repositoryRun['duration_ms'] = self::elapsedMilliseconds($repositoryStarted);
            $recorder->event('repository.completed', [
                'repository' => $target,
                'outcome' => 'success',
                'duration_ms' => self::elapsedMilliseconds($repositoryStarted),
                'finding_count' => 0,
            ]);
            $checkpoint($repositoryRun, [], []);
            return [
                'repository_run' => $repositoryRun,
                'findings' => [],
                'repository_errors' => [],
                'deadline_reached' => false,
                'verification_job' => null,
            ];
        }

        $candidateArtifact = self::persistCandidates($artifacts, $target, $revision, $scannedFindings);
        $priority = VerificationPriority::score($scannedFindings);
        $repositoryRun['status'] = 'verification-queued';
        $repositoryRun['candidate_artifact'] = self::portableArtifact($artifacts, $candidateArtifact);
        $repositoryRun['verification_priority'] = $priority;
        $checkpoint($repositoryRun, [], []);
        $recorder->event('repository.verification_queued', [
            'repository' => $target,
            'lane' => $lane,
            'revision' => $revision,
            'finding_count' => count($scannedFindings),
            'priority' => $priority,
            'candidate_artifact' => $repositoryRun['candidate_artifact'],
        ]);

        return [
            'repository_run' => $repositoryRun,
            'findings' => [],
            'repository_errors' => [],
            'deadline_reached' => false,
            'verification_job' => [
                'index' => $index,
                'target' => $target,
                'lane' => $lane,
                'local_target' => $localTarget,
                'revision' => $revision,
                'candidate_artifact' => $candidateArtifact,
                'priority' => $priority,
                'repository_run' => $repositoryRun,
                'repository_errors' => [],
                'repository_started' => $repositoryStarted,
            ],
        ];
    }

    /**
     * @param VerificationJob $job
     * @param Closure(array<string, mixed>, list<array<string, mixed>>, list<array<string, mixed>>): void $checkpoint
     * @return RepositoryResult
     */
    private static function verifyRepository(
        array $job,
        string $checkouts,
        string $artifacts,
        RepositoryManager $repositoryManager,
        Verifier $verifier,
        Fixer $fixer,
        EvolutionStore $evolution,
        ProcessRunner $processRunner,
        Options $options,
        RunRecorder $recorder,
        Closure $checkpoint,
        AdjustableSemaphore $deterministicSlots,
        ?AdjustableSemaphore $sonnetSlots,
        AdjustableSemaphore $dockerSlots,
        AdjustableSemaphore $checkoutSlots,
        ?SonnetPlanner $sonnetPlanner,
    ): array {
        $target = $job['target'];
        $lane = $job['lane'];
        $revision = $job['revision'];
        $repositoryStarted = $job['repository_started'];
        $repositoryRun = $job['repository_run'];
        $repositoryErrors = $job['repository_errors'];
        /** @var array<string, array<string, int|string>> $phases */
        $phases = is_array($repositoryRun['phases'] ?? null) ? $repositoryRun['phases'] : [];
        $phase = 'rematerialize';
        $phaseStarted = microtime(true);
        $checkoutLock = null;
        $findings = [];

        $repositoryRun['status'] = 'verifying';
        $checkpoint($repositoryRun, [], $repositoryErrors);
        $recorder->event('repository.verification.started', [
            'repository' => $target,
            'lane' => $lane,
            'priority' => $job['priority'],
        ]);
        try {
            $checkoutLock = $checkoutSlots->acquire();
            $recorder->event('repository.rematerialize.started', [
                'repository' => $target,
                'revision' => $revision,
            ]);
            $checkout = $repositoryManager->materializeRevision(
                $target,
                $checkouts,
                $options->outputDirectory,
                $revision,
            );
            $phases['rematerialize'] = self::successfulPhase($phaseStarted);
            $repositoryRun['phases'] = $phases;
            $recorder->event('repository.rematerialize.finished', [
                'repository' => $target,
                'outcome' => 'success',
                'duration_ms' => self::elapsedMilliseconds($phaseStarted),
                'revision' => $repositoryManager->revision($checkout),
            ]);
            $phase = 'verify';
            $phaseStarted = microtime(true);
            $candidateArtifact = $job['candidate_artifact'];
            $scannedFindings = self::loadCandidates($candidateArtifact);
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
                $job['local_target'],
                $lane,
                $deterministicSlots,
                $sonnetSlots,
                $dockerSlots,
                $sonnetPlanner,
            );
            $deferred = is_array($repositoryRun['verification_deferred'] ?? null)
                ? $repositoryRun['verification_deferred']
                : null;
            $deferredReason = is_string($deferred['reason_code'] ?? null)
                ? $deferred['reason_code']
                : 'verify/deferred';
            $deferredProcessed = is_int($deferred['processed_candidates'] ?? null)
                ? $deferred['processed_candidates']
                : count($findings);
            $deferredRemaining = is_int($deferred['remaining_candidates'] ?? null)
                ? $deferred['remaining_candidates']
                : 0;
            $phases['verify'] = $deferred === null
                ? self::successfulPhase($phaseStarted)
                : [
                    'outcome' => 'partial',
                    'duration_ms' => self::elapsedMilliseconds($phaseStarted),
                    'reason_code' => $deferredReason,
                    'processed_candidates' => $deferredProcessed,
                    'remaining_candidates' => $deferredRemaining,
                ];
            $repositoryRun['phases'] = $phases;
            $repositoryRun['status'] = $deferred === null ? 'completed' : 'partially-verified';
            $repositoryRun['duration_ms'] = self::elapsedMilliseconds($repositoryStarted);
            $recorder->event('repository.verification.finished', [
                'repository' => $target,
                'lane' => $lane,
                'outcome' => $deferred === null ? 'success' : 'partial',
                'duration_ms' => self::elapsedMilliseconds($phaseStarted),
                'finding_count' => count($findings),
            ]);
            $recorder->event('repository.completed', [
                'repository' => $target,
                'outcome' => $deferred === null ? 'success' : 'partially-verified',
                'duration_ms' => self::elapsedMilliseconds($repositoryStarted),
                'finding_count' => count($findings),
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
            return [
                'repository_run' => $repositoryRun,
                'findings' => $findings,
                'repository_errors' => $repositoryErrors,
                'deadline_reached' => true,
            ];
        } catch (Throwable $e) {
            return self::failedRepository(
                $e,
                $target,
                $repositoryStarted,
                $phase,
                $phaseStarted,
                $phases,
                $repositoryRun,
                $repositoryErrors,
                $recorder,
                $checkpoint,
                $options,
            );
        } finally {
            self::removeCheckout($checkouts, $target, $recorder);
            $checkoutLock?->release();
        }

        return [
            'repository_run' => $repositoryRun,
            'findings' => $findings,
            'repository_errors' => $repositoryErrors,
            'deadline_reached' => false,
        ];
    }

    /**
     * @param VerificationJob $job
     * @return RepositoryResult
     */
    private static function deferredVerification(array $job, RunRecorder $recorder): array
    {
        $repositoryRun = $job['repository_run'];
        $repositoryRun['status'] = 'deadline-reached';
        $repositoryRun['duration_ms'] = self::elapsedMilliseconds($job['repository_started']);
        $phases = is_array($repositoryRun['phases'] ?? null) ? $repositoryRun['phases'] : [];
        $phases['verify'] = [
            'outcome' => 'deadline-reached',
            'duration_ms' => 0,
        ];
        $repositoryRun['phases'] = $phases;
        $recorder->event('repository.verification.skipped', [
            'repository' => $job['target'],
            'reason_code' => 'run/deadline-reached',
        ]);
        return [
            'repository_run' => $repositoryRun,
            'findings' => [],
            'repository_errors' => [],
            'deadline_reached' => true,
        ];
    }

    /**
     * @param list<array<string, mixed>> $findings
     */
    private static function persistCandidates(
        string $artifacts,
        string $target,
        ?string $revision,
        array $findings,
    ): string {
        $directory = $artifacts . DIRECTORY_SEPARATOR . 'candidates';
        RepositoryManager::makeDirectory($directory);
        $path = $directory . DIRECTORY_SEPARATOR . hash('sha256', $target) . '.json';
        $temporary = $path . '.tmp-' . bin2hex(random_bytes(4));
        $encoded = json_encode([
            'schema' => 'psalm-online/candidates/v1',
            'repository' => $target,
            'revision' => $revision,
            'findings' => $findings,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
        if (file_put_contents($temporary, $encoded . PHP_EOL) === false || !rename($temporary, $path)) {
            @unlink($temporary);
            throw new RuntimeException('Could not persist verification candidates for ' . $target);
        }
        return $path;
    }

    /** @return list<array<string, mixed>> */
    private static function loadCandidates(string $artifact): array
    {
        if ($artifact === '' || !file_exists($artifact)) {
            throw new RuntimeException('The durable verification candidate artifact is missing');
        }
        /** @var mixed $decoded */
        $decoded = json_decode((string) file_get_contents($artifact), true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded) || !is_array($decoded['findings'] ?? null)) {
            throw new RuntimeException('The durable verification candidate artifact is invalid');
        }
        $findings = [];
        foreach ($decoded['findings'] as $finding) {
            if (!is_array($finding)) {
                continue;
            }
            /** @var array<string, mixed> $finding */
            $findings[] = $finding;
        }
        return $findings;
    }

    /** @psalm-pure */
    private static function portableArtifact(string $artifacts, string $artifact): string
    {
        return 'artifacts/' . str_replace(DIRECTORY_SEPARATOR, '/', substr($artifact, strlen($artifacts) + 1));
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @return array<string, int>
     * @psalm-pure
     */
    private static function countCandidateFamilies(array $findings): array
    {
        return array_count_values(array_map(
            static fn(array $finding): string => is_string($finding['family'] ?? null)
                ? $finding['family']
                : 'unknown',
            $findings,
        ));
    }

    /**
     * @param array<string, array<string, int|string>> $phases
     * @param array<string, mixed> $repositoryRun
     * @param list<array<string, mixed>> $repositoryErrors
     * @param Closure(array<string, mixed>, list<array<string, mixed>>, list<array<string, mixed>>): void $checkpoint
     * @return RepositoryResult
     */
    private static function failedRepository(
        Throwable $e,
        string $target,
        float $repositoryStarted,
        string $phase,
        float $phaseStarted,
        array $phases,
        array $repositoryRun,
        array $repositoryErrors,
        RunRecorder $recorder,
        Closure $checkpoint,
        Options $options,
    ): array {
        $diagnostic = $recorder->diagnostic($e, 'repository/failed');
        $phases[$phase] = [
            'outcome' => 'failed',
            'duration_ms' => self::elapsedMilliseconds($phaseStarted),
            'reason_code' => 'repository/failed',
        ];
        $repositoryRun['phases'] = $phases;
        $repositoryRun['status'] = 'failed';
        $repositoryRun['duration_ms'] = self::elapsedMilliseconds($repositoryStarted);
        $diagnosticIds = is_array($repositoryRun['diagnostic_ids'] ?? null)
            ? array_values(array_filter($repositoryRun['diagnostic_ids'], is_string(...)))
            : [];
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
        $checkpoint($repositoryRun, [], $repositoryErrors);
        self::progress($options, 'repository failed: ' . $target . ': ' . $e->getMessage());
        return [
            'repository_run' => $repositoryRun,
            'findings' => [],
            'repository_errors' => $repositoryErrors,
            'deadline_reached' => false,
            'verification_job' => null,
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
                $repositoryRun['candidate_count'] = count($scannedFindings);
                $repositoryRun['candidate_families'] = self::countCandidateFamilies($scannedFindings);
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
        array &$repositoryRun,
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
        $runtimeCircuitOpen = false;
        $unhealthyStatuses = [];
        $verificationAttempts = 0;
        $repositoryExploited = false;
        $budgetEventRecorded = false;
        $laneLock = null;
        $dockerLock = null;
        try {
            $scannedFindings = VerificationPriority::prioritize($evolution->prioritize($scannedFindings));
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
                $attemptLimit = $repositoryExploited
                    ? self::MAX_DYNAMIC_FINDINGS_PER_PRODUCTIVE_REPOSITORY
                    : self::MAX_DYNAMIC_FINDINGS_PER_REPOSITORY;
                $budgetExhausted = !$options->staticOnly && $verificationAttempts >= $attemptLimit;
                $verificationSkipReasonCode = $runtimeCircuitOpen
                    ? 'verify/repository-runtime-circuit-open'
                    : ($budgetExhausted ? 'verify/repository-attempt-budget-exhausted' : null);
                if ($budgetExhausted && !$budgetEventRecorded) {
                    $budgetEventRecorded = true;
                    $recorder->event('repository.verification.budget_exhausted', [
                        'repository' => $target,
                        'reason_code' => 'verify/repository-attempt-budget-exhausted',
                        'attempts' => $verificationAttempts,
                        'limit' => $attemptLimit,
                    ]);
                }
                if ($verificationSkipReasonCode !== null || $repositoryStackFailureDiagnostic !== null) {
                    $dockerLock?->release();
                    $dockerLock = null;
                    $laneLock?->release();
                    $laneLock = null;
                    $deferredReasonCode = $repositoryStackFailureDiagnostic !== null
                        ? 'verify/cached-repository-stack-failure'
                        : $verificationSkipReasonCode;
                    $repositoryRun['verification_deferred'] = [
                        'reason_code' => $deferredReasonCode,
                        'processed_candidates' => count($findings),
                        'remaining_candidates' => count($scannedFindings) - count($findings),
                        'candidate_artifact' => $repositoryRun['candidate_artifact'] ?? null,
                        'diagnostic_id' => $repositoryStackFailureDiagnostic,
                    ];
                    $recorder->event('repository.verification.deferred', [
                        'repository' => $target,
                        ...$repositoryRun['verification_deferred'],
                    ]);
                    break;
                }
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
                    $verificationSkipReasonCode,
                );
                $verification = is_array($processed['verification'] ?? null)
                    ? $processed['verification']
                    : [];
                if (!$options->staticOnly
                    && $verificationSkipReasonCode === null
                    && ($verification['skipped'] ?? false) !== true
                    && ($verification['supported'] ?? true) === true
                ) {
                    $verificationAttempts++;
                }
                if (($verification['exploited'] ?? false) === true) {
                    $repositoryExploited = true;
                }
                if (($verification['repository_stack_failure'] ?? false) === true
                    && is_string($processed['diagnostic_id'] ?? null)
                ) {
                    $repositoryStackFailureDiagnostic = $processed['diagnostic_id'];
                }
                $sinkReached = ($verification['attack_sink_reached'] ?? false) === true;
                $httpStatus = is_int($verification['http_status'] ?? null) ? $verification['http_status'] : null;
                $healthyResponse = $httpStatus !== null && $httpStatus < 500;
                $verificationAttemptsData = is_array($processed['verification_attempts'] ?? null)
                    ? $processed['verification_attempts']
                    : [];
                /** @var mixed $attempt */
                foreach ($verificationAttemptsData as $attempt) {
                    if (is_array($attempt)
                        && is_int($attempt['http_status'] ?? null)
                        && $attempt['http_status'] < 500
                    ) {
                        $healthyResponse = true;
                        break;
                    }
                }
                if ($sinkReached || $healthyResponse) {
                    $unhealthyStatuses = [];
                } elseif ($httpStatus !== null && $httpStatus >= 500) {
                    $unhealthyStatuses[$httpStatus] = ($unhealthyStatuses[$httpStatus] ?? 0) + 1;
                    if ($unhealthyStatuses[$httpStatus] >= 3 && !$runtimeCircuitOpen) {
                        $runtimeCircuitOpen = true;
                        $recorder->event('repository.verification.circuit_opened', [
                            'repository' => $target,
                            'reason_code' => 'verify/repository-runtime-circuit-open',
                            'http_status' => $httpStatus,
                            'attempts' => $unhealthyStatuses[$httpStatus],
                        ]);
                    }
                }
                $evolution->observe($processed);
                $findings[] = $processed;
                $recorder->event('finding.persisted', [
                    'repository' => $target,
                    'finding' => $fingerprint,
                    'lane' => $lane,
                ]);
                $checkpoint($repositoryRun, $findings, $repositoryErrors);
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
        ?string $verificationSkipReasonCode,
    ): array {
        $finding['repository'] = $repository;
        if ($revision !== null) {
            $finding['revision'] = $revision;
        }
        $fingerprint = (string) ($finding['fingerprint'] ?? hash('sha256', $repository));
        $findingArtifacts = $artifacts . DIRECTORY_SEPARATOR . substr(hash('sha256', $repository), 0, 16)
            . DIRECTORY_SEPARATOR . $fingerprint;
        RepositoryManager::makeDirectory($findingArtifacts);

        if ($verificationSkipReasonCode !== null) {
            $reason = $verificationSkipReasonCode === 'verify/repository-runtime-circuit-open'
                ? 'repository-runtime-unhealthy'
                : 'repository-attempt-budget-exhausted';
            $finding['verification'] = [
                'exploited' => false,
                'causal_effect_observed' => false,
                'benign_control_passed' => false,
                'supported' => true,
                'skipped' => true,
                'reason' => $reason,
                'reason_code' => $verificationSkipReasonCode,
            ];
            $finding['fix'] = [
                'available' => false,
                'proven' => false,
                'reason' => 'verification-skipped',
            ];
            $recorder->event('finding.original_verification.skipped', [
                'repository' => $repository,
                'finding' => $fingerprint,
                'reason_code' => $verificationSkipReasonCode,
            ]);
            return self::persistFinding($findingArtifacts, $finding);
        }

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
                'reason_code' => self::verificationReasonCode($originalProof),
                'sink_reached' => $originalProof['attack_sink_reached'],
                'http_status' => $originalProof['http_status'],
                'route_probe_reason' => $originalProof['route_probe']['reason'],
                'route_probe_elapsed_ms' => $originalProof['route_probe']['elapsed_ms'],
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
                    'reason_code' => self::verificationReasonCode($sonnetProof),
                    'sink_reached' => $sonnetProof['attack_sink_reached'],
                    'http_status' => $sonnetProof['http_status'],
                    'route_probe_reason' => $sonnetProof['route_probe']['reason'],
                    'route_probe_elapsed_ms' => $sonnetProof['route_probe']['elapsed_ms'],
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
            $recorder->event('finding.verification.selected', [
                'repository' => $repository,
                'finding' => $fingerprint,
                'outcome' => $originalProof['exploited'] === true ? 'exploited' : 'not-reproduced',
                'reason_code' => self::verificationReasonCode($originalProof),
                'sink_reached' => $originalProof['attack_sink_reached'],
                'strategy' => $originalProof['strategy'],
            ]);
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

    /**
     * @param array<string, mixed> $proof
     * @psalm-pure
     */
    private static function verificationReasonCode(array $proof): string
    {
        if (($proof['exploited'] ?? false) === true) {
            return 'verify/exploited';
        }
        if (($proof['attack_sink_reached'] ?? false) === true) {
            return 'verify/sink-reached-no-causal-effect';
        }
        $status = is_int($proof['http_status'] ?? null) ? $proof['http_status'] : null;
        if ($status !== null && $status >= 500) {
            return 'verify/http-5xx';
        }
        $routeProbe = is_array($proof['route_probe'] ?? null) ? $proof['route_probe'] : [];
        $routeReason = is_string($routeProbe['reason'] ?? null) ? $routeProbe['reason'] : null;
        if ($routeReason === 'deadline') {
            return 'verify/route-probe-deadline';
        }
        if ($routeReason === 'stable-http-miss') {
            return 'verify/route-not-served';
        }
        if ($status !== null && $status >= 400) {
            return 'verify/http-4xx';
        }
        return 'verify/sink-not-reached';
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
        $families = [];
        $staticFindings = 0;
        $summarizedRepositories = [];
        foreach ($repositoryRuns as $repositoryRun) {
            if (!is_int($repositoryRun['candidate_count'] ?? null)) {
                continue;
            }
            $staticFindings += $repositoryRun['candidate_count'];
            if (is_string($repositoryRun['target'] ?? null)) {
                $summarizedRepositories[$repositoryRun['target']] = true;
            }
            if (!is_array($repositoryRun['candidate_families'] ?? null)) {
                continue;
            }
            $candidateFamilies = array_filter($repositoryRun['candidate_families'], is_int(...));
            foreach ($candidateFamilies as $family => $count) {
                if (is_string($family)) {
                    $families[$family] = ($families[$family] ?? 0) + $count;
                }
            }
        }
        foreach ($findings as $finding) {
            $repository = is_string($finding['repository'] ?? null) ? $finding['repository'] : null;
            if ($repository !== null && isset($summarizedRepositories[$repository])) {
                continue;
            }
            $family = is_string($finding['family'] ?? null) ? $finding['family'] : 'unknown';
            $families[$family] = ($families[$family] ?? 0) + 1;
            $staticFindings++;
        }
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
                'static_findings' => $staticFindings,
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
                'repositories_partially_verified' => count(array_filter(
                    $repositoryRuns,
                    static fn(array $repository): bool => ($repository['status'] ?? null) === 'partially-verified',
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
