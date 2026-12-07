<?php

declare(strict_types=1);

namespace Psalm\Internal\Cli;

use InvalidArgumentException;
use Psalm\Internal\CliUtils;
use Psalm\Internal\Mcp\ProcessGroup;
use Psalm\Internal\Online\Fixer;
use Psalm\Internal\Online\Options;
use Psalm\Internal\Online\ProcessRunner;
use Psalm\Internal\Online\RepositoryManager;
use Psalm\Internal\Online\RunDeadlineReached;
use Psalm\Internal\Online\RunWindow;
use Psalm\Internal\Online\SatoriSynchronizer;
use Psalm\Internal\Online\Scanner;
use Psalm\Internal\Online\StackLauncher;
use Psalm\Internal\Online\Verifier;
use RuntimeException;
use SebastianBergmann\Diff\Differ;
use SebastianBergmann\Diff\Output\StrictUnifiedDiffOutputBuilder;
use Throwable;

use function array_count_values;
use function array_filter;
use function array_map;
use function array_slice;
use function array_values;
use function bin2hex;
use function chmod;
use function count;
use function dirname;
use function file_get_contents;
use function file_put_contents;
use function fwrite;
use function gmdate;
use function hash;
use function is_array;
use function is_file;
use function is_string;
use function json_encode;
use function random_bytes;
use function realpath;
use function str_starts_with;
use function trim;

use const DIRECTORY_SEPARATOR;
use const JSON_PRETTY_PRINT;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const PHP_BINARY;
use const PHP_EOL;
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

            $runWindow = $options->runMinutes === null
                ? null
                : RunWindow::fromMinutes($options->runMinutes, $options->runDrainMinutes);
            $processRunner = new ProcessRunner($runWindow);
            $repositoryManager = new RepositoryManager($processRunner);
            $scanner = new Scanner($processRunner, $psalm, $options->scanTimeout);
            $verifier = new Verifier(
                new StackLauncher($processRunner, $options->buildTimeout, $options->verifyTimeout),
                $options->verifyTimeout,
            );
            $fixer = new Fixer();
            $targets = $repositoryManager->targets($options);
            $findings = [];
            $repositoryErrors = [];
            $attemptedTargets = [];
            $deadlineReached = false;

            foreach ($targets as $target) {
                if ($runWindow?->expired()) {
                    $deadlineReached = true;
                    self::progress($options, 'run deadline reached');
                    break;
                }
                if ($runWindow?->admissionClosed()) {
                    self::progress(
                        $options,
                        'run draining; no new repositories will be admitted for the final '
                            . $options->runDrainMinutes . ' minutes',
                    );
                    break;
                }
                $attemptedTargets[] = $target;
                self::progress($options, 'materializing ' . $target);
                try {
                    $checkout = $repositoryManager->materialize(
                        $target,
                        $checkouts,
                        $options->outputDirectory,
                    );
                    $revision = $repositoryManager->revision($checkout);
                    self::progress($options, 'scanning ' . $target);
                    foreach ($scanner->scan($checkout) as $finding) {
                        $findings[] = self::processFinding(
                            $target,
                            $checkout,
                            $artifacts,
                            $finding,
                            $revision,
                            $verifier,
                            $fixer,
                            $processRunner,
                            $options,
                        );
                    }
                } catch (RunDeadlineReached) {
                    $deadlineReached = true;
                    self::progress($options, 'run deadline reached while processing ' . $target);
                    break;
                } catch (Throwable $e) {
                    $repositoryErrors[] = ['repository' => $target, 'error' => $e->getMessage()];
                    self::progress($options, 'repository failed: ' . $target . ': ' . $e->getMessage());
                }
            }

            $document = self::document(
                $runDirectory,
                $attemptedTargets,
                array_slice($targets, count($attemptedTargets)),
                $findings,
                $repositoryErrors,
                $runWindow,
            );
            if ($options->satoriSync && !$deadlineReached) {
                self::progress($options, 'synchronizing verified findings to Satori');
                try {
                    $document['satori'] = (new SatoriSynchronizer($processRunner))->synchronize(
                        $document,
                        $runDirectory,
                        $options,
                    );
                } catch (RunDeadlineReached) {
                    $deadlineReached = true;
                    $document['satori'] = ['skipped' => true, 'reason' => 'run-deadline-reached'];
                    self::progress($options, 'run deadline reached while synchronizing to Satori');
                }
            } elseif ($options->satoriSync) {
                $document['satori'] = ['skipped' => true, 'reason' => 'run-deadline-reached'];
            }
            if ($runWindow !== null) {
                $document['run_window'] = $runWindow->metadata();
                $document['run_window']['deadline_reached'] = $deadlineReached || $runWindow->expired();
            }
            $json = json_encode($document, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
            if (file_put_contents($runDirectory . DIRECTORY_SEPARATOR . 'run.json', $json) === false) {
                throw new RuntimeException('Could not write the durable run report');
            }
            echo $json;

            return 0;
        } catch (InvalidArgumentException $e) {
            fwrite(STDERR, $e->getMessage() . PHP_EOL . self::help());
            return 2;
        } catch (Throwable $e) {
            fwrite(STDERR, 'psalm online failed: ' . $e->getMessage() . PHP_EOL);
            return 1;
        }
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
    ): array {
        $finding['repository'] = $repository;
        if ($revision !== null) {
            $finding['revision'] = $revision;
        }
        $fingerprint = (string) ($finding['fingerprint'] ?? hash('sha256', $repository));
        $findingArtifacts = $artifacts . DIRECTORY_SEPARATOR . $fingerprint;
        RepositoryManager::makeDirectory($findingArtifacts);

        $file = null;
        $original = null;
        try {
            $file = self::findingFile($checkout, $finding);
            $original = file_get_contents($file);
            if (!is_string($original)) {
                throw new RuntimeException('Could not read finding source file');
            }

            if (($finding['verification_supported'] ?? true) !== true) {
                $reason = is_string($finding['verification_limit_reason'] ?? null)
                    ? $finding['verification_limit_reason']
                    : 'verification-not-supported';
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
            $originalProof = $verifier->verify($finding, $checkout, $findingArtifacts . '/original');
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
            $fixedProof = $verifier->verify($verificationFinding, $checkout, $findingArtifacts . '/fixed');
            if (file_put_contents($file, $original) === false) {
                throw new RuntimeException('Could not restore vulnerable source for the proof sandwich');
            }
            // Reproduce the exact original finding after restoring the source. Candidate-specific
            // controls are useful for proving the patch, but must not change the baseline evidence.
            $restoredProof = $verifier->verify($finding, $checkout, $findingArtifacts . '/restored');
            $proven = $fixedProof['exploited'] === false
                && $fixedProof['causal_effect_observed'] === false
                && $fixedProof['benign_control_passed'] === true
                && $restoredProof['exploited'] === true;

            if ($proven && file_put_contents($file, $fixed) === false) {
                throw new RuntimeException('Could not retain the proven fix in the checkout');
            }
            if (!$proven) {
                file_put_contents($file, $original);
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
        } catch (RunDeadlineReached $e) {
            if ($file !== null && $original !== null) {
                file_put_contents($file, $original);
            }
            throw $e;
        } catch (Throwable $e) {
            if (str_starts_with($e->getMessage(), 'operational-failure:')) {
                $finding['verification'] = [
                    'exploited' => false,
                    'causal_effect_observed' => false,
                    'benign_control_passed' => false,
                    'supported' => true,
                    'operational_failure' => true,
                    'reason' => $e->getMessage(),
                ];
                $finding['fix'] = [
                    'available' => false,
                    'proven' => false,
                    'reason' => 'verification-operational-failure',
                ];
            } else {
                $finding['error'] = $e->getMessage();
            }
            return self::persistFinding($findingArtifacts, $finding);
        }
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
        $json = json_encode($finding, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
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
     * @param list<array{repository: string, error: string}> $repositoryErrors
     * @return array<string, mixed>
     */
    private static function document(
        string $runDirectory,
        array $targets,
        array $notAdmittedTargets,
        array $findings,
        array $repositoryErrors,
        ?RunWindow $runWindow,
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

        $document = [
            'schema' => 'psalm-online/v1',
            'status' => $repositoryErrors === [] ? 'completed' : 'completed-with-errors',
            'artifacts' => $runDirectory,
            'repositories' => $targets,
            'not_admitted_repositories' => $notAdmittedTargets,
            'summary' => [
                'repositories' => count($targets),
                'not_admitted_repositories' => count($notAdmittedTargets),
                'static_findings' => count($findings),
                'exploited' => $exploited,
                'proven_fixes' => $fixed,
                'operational_failures' => $operationalFailures,
                'families' => $families,
            ],
            'repository_errors' => $repositoryErrors,
            'findings' => $findings,
        ];
        if ($runWindow !== null) {
            $document['run_window'] = $runWindow->metadata();
        }

        return $document;
    }

    private static function progress(Options $options, string $message): void
    {
        if ($options->progress) {
            fwrite(STDERR, '[psalm online] ' . $message . PHP_EOL);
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
  --limit=20               Maximum repositories (default: 20)
  --out=DIR                Durable private output root (default: ./runs/psalm-online)
  --scan-timeout=SECONDS   Timeout for each static scan (default: 300)
  --build-timeout=SECONDS  Timeout for building the repository's real stack (default: 600)
  --verify-timeout=SECONDS Timeout for each runtime action (default: 30)
  --run-minutes=MINUTES    Bound the complete run to this many minutes
  --run-drain-minutes=MIN  Stop admitting repositories this long before the deadline (default: 15)
  --no-fix                 Verify findings without synthesizing fixes
  --satori-sync            Create private Satori issues for verified exploits
  --satori-cli=COMMAND     Satori CLI executable (default: satori-v2)
  --satori-profile=NAME    Satori credential profile (default: CLI/default environment)
  --no-progress            Emit only the final psalm-online/v1 JSON document
  -h, --help               Show this help

Supported verified families: OS command execution, code execution through attacker-controlled callables,
local file inclusion, and server-side request forgery.
HELP;
    }
}
