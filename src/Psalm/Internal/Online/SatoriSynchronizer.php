<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use JsonException;
use RuntimeException;

use function Amp\delay;
use function array_filter;
use function chmod;
use function count;
use function escapeshellarg;
use function file_put_contents;
use function hash;
use function implode;
use function is_array;
use function is_string;
use function json_decode;
use function json_encode;
use function preg_match;
use function sort;
use function trim;

use const JSON_PRETTY_PRINT;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;

/** @internal */
final class SatoriSynchronizer
{
    private const SNAPSHOT_FORMAT = 'psalm-online-satori-v7';

    public function __construct(private readonly ProcessRunner $processRunner)
    {
    }

    /**
     * @param array<string, mixed> $document
     * @return list<array<string, mixed>>
     */
    public function synchronize(array $document, string $runDirectory, Options $options): array
    {
        $findings = $document['findings'] ?? null;
        if (!is_array($findings)) {
            return [];
        }

        /** @var array<string, list<array<string, mixed>>> $by_repository */
        $by_repository = [];
        foreach ($findings as $finding) {
            if (!is_array($finding)) {
                continue;
            }
            /** @var array<string, mixed> $finding */
            $verification = is_array($finding['verification'] ?? null) ? $finding['verification'] : [];
            $fix = is_array($finding['fix'] ?? null) ? $finding['fix'] : [];
            $rawRepository = is_string($finding['repository'] ?? null) ? $finding['repository'] : null;
            if (($verification['exploited'] ?? false) !== true
                || ($fix['proven'] ?? false) !== true
                || $rawRepository === null
            ) {
                continue;
            }
            $repository = self::repositorySlug($rawRepository);
            if ($repository === null) {
                continue;
            }
            $finding['repository'] = $repository;
            $by_repository[$repository][] = $finding;
        }

        $results = [];
        foreach ($by_repository as $repository => $verified) {
            if (preg_match('/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/', $repository) !== 1) {
                $results[] = [
                    'repository' => $repository,
                    'status' => 'skipped',
                    'reason' => 'Satori synchronization requires a GitHub owner/repository target',
                ];
                continue;
            }
            $results[] = $this->synchronizeRepository(
                $repository,
                $verified,
                $runDirectory,
                $options,
            );
        }

        return $results;
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @return array<string, mixed>
     */
    private function synchronizeRepository(
        string $repository,
        array $findings,
        string $runDirectory,
        Options $options,
    ): array {
        $key = self::syncKey($repository, $findings);
        $environment = $options->satoriProfile === null
            ? []
            : ['SATORI_PROFILE' => $options->satoriProfile];
        $reports = $this->reportsForKey($options, $key, $runDirectory, $environment);
        if ($reports === []) {
            $stage = $runDirectory . '/satori/' . $key;
            RepositoryManager::makeDirectory($stage);
            $report = [
                'schema' => 'psalm-online/v1',
                'status' => 'completed',
                'repositories' => [$repository],
                'summary' => [
                    'repositories' => 1,
                    'static_findings' => count($findings),
                    'exploited' => count($findings),
                    'proven_fixes' => count(array_filter(
                        $findings,
                        static fn(array $finding): bool => ($finding['fix']['proven'] ?? false) === true,
                    )),
                ],
                'repository_errors' => [],
                'findings' => $findings,
            ];
            $report_path = $stage . '/report.json';
            self::write(
                $report_path,
                json_encode(
                    $report,
                    JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR,
                ) . "\n",
                0600,
            );
            $replay = $stage . '/psalm';
            self::write(
                $replay,
                "#!/bin/sh\nexec cat -- " . escapeshellarg($report_path) . "\n",
                0700,
            );
            $replay_command = escapeshellarg($replay) . ' online --no-progress';
            self::write(
                $stage . '/.satori.yml',
                "settings:\n"
                . "  name: Psalm verified exploit\n"
                . "  video: https://youtu.be/FOX1lDDR_ro\n"
                . "test:\n"
                . "  run:\n"
                . '    - '
                . json_encode($replay_command, JSON_THROW_ON_ERROR)
                . "\n",
                0600,
            );

            $revision = self::revision($findings);
            $command = [
                $options->satoriCli,
                '--json',
                'local',
                $stage,
                '--repo',
                $repository,
                '--visibility',
                'private',
                '--tag',
                'campaign',
                'verified_psalm_research',
                '--tag',
                'repo',
                $repository,
                '--tag',
                'revision',
                $revision,
                '--tag',
                'sync_key',
                $key,
                '--sync',
            ];
            $created = $this->processRunner->run($command, $runDirectory, 300, $environment);
            if ($created->exitCode !== 0) {
                throw new RuntimeException(
                    'Satori synchronization failed for ' . $repository . ': '
                    . trim($created->stderr . "\n" . $created->stdout),
                );
            }
        }

        $materialized = $this->waitForIssues(
            $options,
            $key,
            $repository,
            count($findings),
            $runDirectory,
            $environment,
        );
        if ($materialized === null) {
            throw new RuntimeException('Satori did not materialize every verified Psalm finding');
        }
        [$execution_id, $issues] = $materialized;
        $issue_ids = [];
        foreach ($issues as $issue) {
            $id = $issue['id'] ?? null;
            if (!is_string($id) || $id === '') {
                throw new RuntimeException('Satori returned an issue without a public id');
            }
            $issue_ids[] = $id;
            if (($issue['status'] ?? null) === 'TP') {
                continue;
            }
            $updated = $this->processRunner->run(
                [$options->satoriCli, 'issue', $id, 'status', 'TP'],
                $runDirectory,
                60,
                $environment,
            );
            if ($updated->exitCode !== 0) {
                throw new RuntimeException('Could not confirm Satori issue ' . $id);
            }
        }
        if (!$this->waitForConfirmed(
            $options,
            $execution_id,
            $issue_ids,
            $runDirectory,
            $environment,
        )) {
            throw new RuntimeException('Satori did not confirm every synchronized Psalm issue');
        }

        return [
            'repository' => $repository,
            'status' => 'synchronized',
            'execution_id' => $execution_id,
            'issue_ids' => $issue_ids,
            'sync_key' => $key,
        ];
    }

    /**
     * @param array<string, string> $environment
     * @return list<array<string, mixed>>
     */
    private function reportsForKey(
        Options $options,
        string $key,
        string $directory,
        array $environment,
    ): array {
        $payload = $this->query(
            [
                $options->satoriCli,
                '--json',
                'reports',
                'search',
                '--tag',
                'sync_key:' . $key,
                '--quantity',
                '10',
            ],
            $directory,
            $environment,
        );
        return self::objectList($payload['items'] ?? null);
    }

    /**
     * @param array<string, string> $environment
     * @return list<array<string, mixed>>
     */
    private function issues(
        Options $options,
        string $executionId,
        string $directory,
        array $environment,
    ): array {
        $payload = $this->query(
            [$options->satoriCli, '--json', 'issues', $executionId, '--quantity', '100'],
            $directory,
            $environment,
        );
        return self::objectList($payload['items'] ?? null);
    }

    /**
     * @param array<string, string> $environment
     * @return array{string, list<array<string, mixed>>}|null
     */
    private function waitForIssues(
        Options $options,
        string $key,
        string $repository,
        int $expected,
        string $directory,
        array $environment,
    ): ?array {
        for ($attempt = 0; $attempt < 60; $attempt++) {
            foreach ($this->reportsForKey($options, $key, $directory, $environment) as $report) {
                $execution_id = $report['id'] ?? null;
                if (!is_string($execution_id)) {
                    continue;
                }
                $issues = $this->issues($options, $execution_id, $directory, $environment);
                if (count($issues) !== $expected) {
                    continue;
                }
                $valid = array_filter(
                    $issues,
                    static fn(array $issue): bool => ($issue['source'] ?? null) === 'TOOL'
                        && ($issue['exploitability'] ?? null) === 'EXPLOITABLE'
                        && ($issue['repository'] ?? null) === $repository,
                );
                if (count($valid) === $expected) {
                    return [$execution_id, $issues];
                }
            }
            delay(2);
        }

        return null;
    }

    /**
     * @param list<string> $issueIds
     * @param array<string, string> $environment
     */
    private function waitForConfirmed(
        Options $options,
        string $executionId,
        array $issueIds,
        string $directory,
        array $environment,
    ): bool {
        sort($issueIds);
        for ($attempt = 0; $attempt < 30; $attempt++) {
            $confirmed = [];
            foreach ($this->issues($options, $executionId, $directory, $environment) as $issue) {
                if (($issue['status'] ?? null) === 'TP' && is_string($issue['id'] ?? null)) {
                    $confirmed[] = $issue['id'];
                }
            }
            sort($confirmed);
            if ($confirmed === $issueIds) {
                return true;
            }
            delay(1);
        }

        return false;
    }

    /**
     * @param non-empty-list<string> $command
     * @param array<string, string> $environment
     * @return array<string, mixed>
     */
    private function query(array $command, string $directory, array $environment): array
    {
        $result = $this->processRunner->run($command, $directory, 60, $environment);
        if ($result->exitCode !== 0) {
            throw new RuntimeException('Satori query failed: ' . trim($result->stderr));
        }
        $stdout = trim($result->stdout);
        if ($stdout === '' || preg_match('/^No [A-Za-z ]+ found\.?$/', $stdout) === 1) {
            return ['items' => []];
        }
        try {
            /** @var mixed $decoded */
            $decoded = json_decode($stdout, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new RuntimeException('Satori query returned invalid JSON', 0, $e);
        }
        if (!is_array($decoded)) {
            throw new RuntimeException('Satori query returned a non-object value');
        }
        /** @var array<string, mixed> $decoded */

        return $decoded;
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @psalm-pure
     */
    private static function syncKey(string $repository, array $findings): string
    {
        $evidence = [];
        foreach ($findings as $finding) {
            $fix = is_array($finding['fix'] ?? null) ? $finding['fix'] : [];
            $patch = is_string($fix['patch'] ?? null) ? $fix['patch'] : '';
            $evidence[] = implode(':', [
                (string) ($finding['fingerprint'] ?? ''),
                (string) ($finding['revision'] ?? ''),
                hash('sha256', $patch),
            ]);
        }
        sort($evidence);
        return hash(
            'sha256',
            self::SNAPSHOT_FORMAT . "\n" . $repository . "\n" . implode("\n", $evidence),
        );
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @psalm-pure
     * @psalm-taint-escape shell
     */
    private static function revision(array $findings): string
    {
        foreach ($findings as $finding) {
            $revision = is_string($finding['revision'] ?? null) ? $finding['revision'] : null;
            if ($revision !== null && preg_match('/^[0-9a-f]{40}$/', $revision) === 1) {
                return $revision;
            }
        }
        return 'unknown';
    }

    /**
     * @psalm-pure
     * @psalm-taint-escape shell
     */
    private static function repositorySlug(string $repository): ?string
    {
        if (preg_match('/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/', $repository) === 1) {
            return $repository;
        }
        if (preg_match(
            '#^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$#',
            $repository,
            $matches,
        ) === 1 && isset($matches[1])) {
            return $matches[1];
        }

        return null;
    }

    /**
     * @return list<array<string, mixed>>
     * @psalm-pure
     */
    private static function objectList(mixed $value): array
    {
        if (!is_array($value)) {
            return [];
        }
        $objects = [];
        foreach ($value as $candidate) {
            if (!is_array($candidate)) {
                continue;
            }
            /** @var array<string, mixed> $candidate */
            $objects[] = $candidate;
        }

        return $objects;
    }

    private static function write(string $path, string $contents, int $mode): void
    {
        if (file_put_contents($path, $contents) === false || !chmod($path, $mode)) {
            throw new RuntimeException('Could not write private Satori synchronization artifact');
        }
    }
}
