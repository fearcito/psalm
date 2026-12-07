<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use RuntimeException;

use function array_map;
use function bin2hex;
use function chmod;
use function count;
use function dirname;
use function file_get_contents;
use function file_put_contents;
use function gmdate;
use function hash;
use function is_array;
use function is_file;
use function is_int;
use function is_string;
use function implode;
use function json_decode;
use function json_encode;
use function random_bytes;
use function rename;
use function sprintf;
use function substr;
use function usort;

use const JSON_INVALID_UTF8_SUBSTITUTE;
use const JSON_PRETTY_PRINT;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const LOCK_EX;

/** @internal */
final class EvolutionStore
{
    private readonly string $path;

    /** @var array<string, array<string, mixed>> */
    private array $recipes = [];

    public function __construct(string $outputDirectory, private readonly RunRecorder $recorder)
    {
        $this->path = $outputDirectory . '/state/evolution.json';
        $this->load();
        $this->recorder->event('evolution.loaded', [
            'recipe_count' => count($this->recipes),
            'artifact' => $this->recorder->portablePath($this->path),
        ]);
    }

    /**
     * Promote findings whose structural recipe has produced exploits and proven fixes in earlier repositories.
     *
     * @param list<array<string, mixed>> $findings
     * @return list<array<string, mixed>>
     */
    public function prioritize(array $findings): array
    {
        $ranked = [];
        foreach ($findings as $position => $finding) {
            $key = self::key($finding);
            $recipe = $this->recipes[$key] ?? null;
            $score = is_array($recipe)
                ? 10 * (int) ($recipe['proven_fixes'] ?? 0) + (int) ($recipe['exploits'] ?? 0)
                : 0;
            if ($score > 0) {
                $finding['evolution'] = [
                    'recipe_id' => $key,
                    'score' => $score,
                    'prior_exploits' => (int) ($recipe['exploits'] ?? 0),
                    'prior_proven_fixes' => (int) ($recipe['proven_fixes'] ?? 0),
                ];
                $this->recorder->event('evolution.recipe_applied', [
                    'finding' => $finding['fingerprint'] ?? null,
                    'recipe_id' => $key,
                    'score' => $score,
                ]);
            }
            $ranked[] = ['position' => $position, 'score' => $score, 'finding' => $finding];
        }
        usort(
            $ranked,
            static fn(array $left, array $right): int => $right['score'] <=> $left['score']
                ?: $left['position'] <=> $right['position'],
        );

        return array_map(static fn(array $item): array => $item['finding'], $ranked);
    }

    /** @param array<string, mixed> $finding */
    public function observe(array $finding): void
    {
        $verification = is_array($finding['verification'] ?? null) ? $finding['verification'] : [];
        if (($verification['exploited'] ?? false) !== true) {
            return;
        }
        $fix = is_array($finding['fix'] ?? null) ? $finding['fix'] : [];

        $key = self::key($finding);
        $recipe = $this->recipes[$key] ?? self::recipe($finding);
        $recipe['exploits'] = (int) ($recipe['exploits'] ?? 0) + 1;
        $recipe['last_promoted_at'] = gmdate('Y-m-d\TH:i:s\Z');
        if (isset($verification['attack_attempts'])
            && is_int($verification['attack_attempts'])
            && $verification['attack_attempts'] > 0
        ) {
            $attemptKey = (string) ($verification['attack_attempts'] - 1);
            $attemptCounts = is_array($recipe['successful_attempts'] ?? null)
                ? $recipe['successful_attempts']
                : [];
            $attemptCounts[$attemptKey] = (int) ($attemptCounts[$attemptKey] ?? 0) + 1;
            $recipe['successful_attempts'] = $attemptCounts;
        }
        if (($fix['proven'] ?? false) === true) {
            $recipe['proven_fixes'] = (int) ($recipe['proven_fixes'] ?? 0) + 1;
            if (isset($fix['operator']) && is_string($fix['operator']) && $fix['operator'] !== '') {
                $operators = is_array($recipe['operators'] ?? null) ? $recipe['operators'] : [];
                $operators[$fix['operator']] = (int) ($operators[$fix['operator']] ?? 0) + 1;
                $recipe['operators'] = $operators;
            }
        }
        $this->recipes[$key] = $recipe;
        $this->persist();
        $this->recorder->event('evolution.recipe_promoted', [
            'finding' => $finding['fingerprint'] ?? null,
            'recipe_id' => $key,
            'exploits' => $recipe['exploits'],
            'proven_fixes' => (int) ($recipe['proven_fixes'] ?? 0),
        ]);
    }

    /**
     * @param array<string, mixed> $finding
     * @psalm-pure
     */
    private static function key(array $finding): string
    {
        $input = is_array($finding['input'] ?? null) ? $finding['input'] : [];
        $parts = [
            is_string($finding['family'] ?? null) ? $finding['family'] : 'unknown',
            is_string($finding['issue_type'] ?? null)
                ? $finding['issue_type']
                : (is_string($finding['type'] ?? null) ? $finding['type'] : 'unknown'),
            is_string($input['method'] ?? null) ? $input['method'] : 'unknown',
            is_string($input['superglobal'] ?? null)
                ? $input['superglobal']
                : (is_string($input['location'] ?? null) ? $input['location'] : 'unknown'),
        ];
        return substr(hash('sha256', implode("\0", $parts)), 0, 24);
    }

    /**
     * @param array<string, mixed> $finding
     * @return array<string, mixed>
     * @psalm-pure
     */
    private static function recipe(array $finding): array
    {
        $input = is_array($finding['input'] ?? null) ? $finding['input'] : [];
        return [
            'family' => is_string($finding['family'] ?? null) ? $finding['family'] : 'unknown',
            'issue_type' => is_string($finding['issue_type'] ?? null)
                ? $finding['issue_type']
                : (is_string($finding['type'] ?? null) ? $finding['type'] : 'unknown'),
            'method' => is_string($input['method'] ?? null) ? $input['method'] : 'unknown',
            'location' => is_string($input['superglobal'] ?? null)
                ? $input['superglobal']
                : (is_string($input['location'] ?? null) ? $input['location'] : 'unknown'),
            'exploits' => 0,
            'proven_fixes' => 0,
            'successful_attempts' => [],
            'operators' => [],
        ];
    }

    private function load(): void
    {
        if (!is_file($this->path)) {
            return;
        }
        $contents = file_get_contents($this->path);
        if ($contents === false) {
            return;
        }
        $decoded = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded) || !is_array($decoded['recipes'] ?? null)) {
            throw new RuntimeException('Evolution state has an unexpected schema');
        }
        foreach ($decoded['recipes'] as $key => $recipe) {
            if (!is_string($key)
                || !is_array($recipe)
                || !isset($recipe['family'], $recipe['issue_type'], $recipe['method'], $recipe['location'])
                || !is_string($recipe['family'])
                || !is_string($recipe['issue_type'])
                || !is_string($recipe['method'])
                || !is_string($recipe['location'])
                || !isset($recipe['exploits'], $recipe['proven_fixes'])
                || !is_int($recipe['exploits'])
                || !is_int($recipe['proven_fixes'])
            ) {
                continue;
            }
            $this->recipes[$key] = [
                'family' => $recipe['family'],
                'issue_type' => $recipe['issue_type'],
                'method' => $recipe['method'],
                'location' => $recipe['location'],
                'exploits' => $recipe['exploits'],
                'proven_fixes' => $recipe['proven_fixes'],
                'successful_attempts' => [],
                'operators' => [],
            ];
        }
    }

    private function persist(): void
    {
        RepositoryManager::makeDirectory(dirname($this->path));
        $temporary = $this->path . '.tmp-' . bin2hex(random_bytes(6));
        $document = [
            'schema' => 'psalm-online/evolution/v1',
            'updated_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'recipes' => $this->recipes,
        ];
        $json = json_encode(
            $document,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR,
        ) . "\n";
        if (file_put_contents($temporary, $json, LOCK_EX) === false
            || !chmod($temporary, 0600)
            || !rename($temporary, $this->path)
        ) {
            throw new RuntimeException(sprintf('Could not atomically write evolution state to %s', $this->path));
        }
    }
}
