<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use RuntimeException;
use Throwable;

use function array_filter;
use function array_keys;
use function array_slice;
use function array_values;
use function chmod;
use function count;
use function file_put_contents;
use function is_array;
use function is_string;
use function json_decode;
use function json_encode;
use function preg_match;
use function str_contains;
use function strlen;
use function substr;
use function trim;

use const JSON_INVALID_UTF8_SUBSTITUTE;
use const JSON_PRETTY_PRINT;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;

/**
 * Sonnet may prioritize static findings and suggest a bounded HTTP request shape. It never supplies payloads,
 * evidence, fixes, commands, or a security verdict; the ordinary verifier remains the only trust boundary.
 *
 * @internal
 */
final class SonnetPlanner
{
    private const MAX_CANDIDATES = 20;
    private const MAX_CONTEXT_BYTES = 6_000;

    public function __construct(
        private readonly ProcessRunner $processRunner,
        private readonly string $model,
        private readonly int $timeout,
        private readonly RunRecorder $recorder,
        private readonly string $claude = 'claude',
    ) {
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @return list<array<string, mixed>>
     */
    public function plan(string $repository, array $findings, string $artifact): array
    {
        if ($findings === []) {
            return [];
        }

        $candidates = array_slice($findings, 0, self::MAX_CANDIDATES);
        $summaries = [];
        foreach ($candidates as $finding) {
            $summaries[] = [
                'fingerprint' => $finding['fingerprint'] ?? null,
                'family' => $finding['family'] ?? null,
                'file' => $finding['file'] ?? null,
                'line' => $finding['line'] ?? null,
                'input' => self::inputSummary($finding['input'] ?? null),
                'source_context' => is_string($finding['affected'] ?? null)
                    ? substr($finding['affected'], 0, self::MAX_CONTEXT_BYTES)
                    : null,
            ];
        }
        $prompt = json_encode([
            'repository' => $repository,
            'task' => 'Rank these PHP taint findings by likelihood of anonymous or low-privilege runtime impact. '
                . 'You may propose one fallback HTTP shape per finding using only method GET/POST, an absolute route '
                . 'path, and an attacker-controlled entry of kind query or body with a name. '
                . 'The engine tries its deterministic request first and generates every payload, oracle, sink marker, '
                . 'and negative control itself. Never return payloads, commands, credentials, fixes, evidence, or a '
                . 'security verdict. Return JSON only as {"fingerprints":["..."],"plans":[{"fingerprint":"...",'
                . '"method":"GET","path":"/route","entry":{"kind":"query","name":"url"}}]}.',
            'candidates' => $summaries,
        ], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);

        $this->recorder->event('sonnet.plan.started', [
            'repository' => $repository,
            'model' => $this->model,
            'candidate_count' => count($candidates),
        ]);
        try {
            $result = $this->processRunner->run(
                [
                    '/usr/bin/env', '-u', 'ANTHROPIC_API_KEY', '-u', 'ANTHROPIC_AUTH_TOKEN',
                    $this->claude, '-p', '--model', $this->model, '--output-format', 'json',
                    '--tools', '', '--allowedTools', '', '--permission-mode', 'dontAsk',
                    '--setting-sources', '', '--strict-mcp-config', '--disable-slash-commands',
                    '--no-session-persistence',
                ],
                '/',
                $this->timeout,
                input: $prompt,
            );
            if ($result->exitCode !== 0) {
                throw new RuntimeException(trim($result->stderr) ?: 'Claude exited unsuccessfully');
            }
            $payload = self::decode($result->stdout);
            $planned = self::apply($findings, $payload);
            self::writeArtifact($artifact, [
                'schema' => 'psalm-online/sonnet-plan/v1',
                'model' => $this->model,
                'payload' => $payload,
            ]);
            $this->recorder->event('sonnet.plan.finished', [
                'repository' => $repository,
                'model' => $this->model,
                'outcome' => 'success',
            ]);
            return $planned;
        } catch (RunDeadlineReached|RunInterrupted $e) {
            throw $e;
        } catch (Throwable $e) {
            self::writeArtifact($artifact, [
                'schema' => 'psalm-online/sonnet-plan/v1',
                'model' => $this->model,
                'error' => $e->getMessage(),
                'fallback' => 'deterministic',
            ]);
            $this->recorder->event('sonnet.plan.finished', [
                'repository' => $repository,
                'model' => $this->model,
                'outcome' => 'fallback',
                'error' => $e->getMessage(),
            ]);
            return $findings;
        }
    }

    /**
     * @return array<string, mixed>|null
     * @psalm-pure
     */
    private static function inputSummary(mixed $input): ?array
    {
        if (!is_array($input)) {
            return null;
        }
        $summary = [];
        foreach (['superglobal', 'key', 'method', 'endpoint_file', 'encoding'] as $field) {
            if (is_string($input[$field] ?? null)) {
                $summary[$field] = $input[$field];
            }
        }
        if (is_array($input['companion_parameters'] ?? null)) {
            $summary['companion_parameter_names'] = array_slice(array_keys($input['companion_parameters']), 0, 32);
        }
        if (is_array($input['required_cookies'] ?? null)) {
            $summary['required_cookie_names'] = array_slice($input['required_cookies'], 0, 32);
        }
        return $summary;
    }

    /**
     * @return array<string, mixed>
     * @psalm-pure
     */
    private static function decode(string $output): array
    {
        /** @var mixed $envelope */
        $envelope = json_decode($output, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($envelope)) {
            throw new RuntimeException('Claude returned an unexpected response');
        }
        /** @var array<string, mixed> $envelope */
        $payload = $envelope['result'] ?? $envelope;
        if (is_string($payload)) {
            $payload = trim($payload);
            if (str_contains($payload, '```')) {
                $payload = preg_match('/```(?:json)?\s*(\{.*\})\s*```/s', $payload, $match) === 1
                    ? ($match[1] ?? $payload)
                    : $payload;
            }
            /** @var mixed $payload */
            $payload = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
        }
        if (!is_array($payload)) {
            throw new RuntimeException('Claude returned no plan object');
        }
        /** @var array<string, mixed> $payload */
        return $payload;
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @param array<string, mixed> $payload
     * @return list<array<string, mixed>>
     * @psalm-pure
     */
    private static function apply(array $findings, array $payload): array
    {
        $byFingerprint = [];
        foreach ($findings as $finding) {
            if (is_string($finding['fingerprint'] ?? null)) {
                $byFingerprint[$finding['fingerprint']] = $finding;
            }
        }
        $plans = [];
        if (is_array($payload['plans'] ?? null)) {
            foreach (array_filter($payload['plans'], is_array(...)) as $plan) {
                if (is_string($plan['fingerprint'] ?? null) && isset($byFingerprint[$plan['fingerprint']])) {
                    $fingerprint = $plan['fingerprint'];
                    $validated = self::validatePlan($plan);
                    if ($validated !== null) {
                        $plans[$fingerprint] = $validated;
                    }
                }
            }
        }

        $ordered = [];
        $seen = [];
        $ranking = is_array($payload['fingerprints'] ?? null) ? $payload['fingerprints'] : [];
        foreach ($ranking as $rankedFingerprint) {
            if (!is_string($rankedFingerprint)
                || isset($seen[$rankedFingerprint])
                || !isset($byFingerprint[$rankedFingerprint])
            ) {
                continue;
            }
            $fingerprint = $rankedFingerprint;
            $finding = $byFingerprint[$fingerprint];
            if (isset($plans[$fingerprint])) {
                $finding['sonnet_input'] = $plans[$fingerprint];
            }
            $ordered[] = $finding;
            $seen[$fingerprint] = true;
        }
        foreach ($findings as $finding) {
            if (is_string($finding['fingerprint'] ?? null) && isset($seen[$finding['fingerprint']])) {
                continue;
            }
            if (is_string($finding['fingerprint'] ?? null) && isset($plans[$finding['fingerprint']])) {
                $finding['sonnet_input'] = $plans[$finding['fingerprint']];
            }
            $ordered[] = $finding;
        }
        return $ordered;
    }

    /**
     * @param array<array-key, mixed> $plan
     * @return array<string, mixed>|null
     * @psalm-pure
     */
    private static function validatePlan(array $plan): ?array
    {
        $method = $plan['method'] ?? null;
        $path = $plan['path'] ?? null;
        $entry = $plan['entry'] ?? null;
        if (($method !== 'GET' && $method !== 'POST')
            || !is_string($path)
            || strlen($path) > 512
            || preg_match('~^/[^\x00-\x1f?#]*$~', $path) !== 1
            || preg_match('#(?:^|/)\.\.(?:/|$)#', $path) === 1
            || !is_array($entry)
            || !is_string($entry['kind'] ?? null)
            || ($entry['kind'] !== 'query' && $entry['kind'] !== 'body')
            || !is_string($entry['name'] ?? null)
            || $entry['name'] === ''
            || strlen($entry['name']) > 128
        ) {
            return null;
        }
        $method = $entry['kind'] === 'body' ? 'POST' : 'GET';
        return [
            'method' => $method,
            'request_path' => $path,
            'key' => $entry['name'],
        ];
    }

    /** @param array<string, mixed> $document */
    private static function writeArtifact(string $path, array $document): void
    {
        $json = json_encode(
            $document,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR,
        ) . "\n";
        if (file_put_contents($path, $json) === false) {
            throw new RuntimeException('Could not write the Sonnet plan artifact');
        }
        chmod($path, 0600);
    }
}
