<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use function count;
use function is_array;
use function is_int;
use function is_string;
use function max;
use function str_contains;
use function str_replace;
use function str_starts_with;
use function strtolower;
use function substr_count;
use function trim;
use function usort;

/**
 * @internal
 * @psalm-immutable
 */
final class VerificationPriority
{
    private const WEIGHTS = [
        'TaintedEval' => 1_000,
        'TaintedCallable' => 980,
        'TaintedShell' => 970,
        'TaintedInclude' => 960,
        'TaintedUnserialize' => 940,
        'TaintedSql' => 920,
        'TaintedNosql' => 910,
        'TaintedSSRF' => 880,
        'TaintedFile' => 850,
        'TaintedUrlScheme' => 820,
        'TaintedHtmlAttribute' => 810,
        'TaintedHtml' => 800,
    ];

    /**
     * @param list<array<string, mixed>> $findings
     * @psalm-pure
     */
    public static function score(array $findings): int
    {
        $priority = 0;
        foreach ($findings as $finding) {
            $priority = max($priority, self::findingScore($finding));
        }
        return $priority * 1_000 + max(0, 1_000 - count($findings));
    }

    /**
     * Keep recipes that have already produced an exploit ahead of unproven findings, then try the highest-impact
     * vulnerability families first. Equal findings retain their scanner order.
     *
     * @param list<array<string, mixed>> $findings
     * @return list<array<string, mixed>>
     * @psalm-pure
     */
    public static function prioritize(array $findings): array
    {
        $ranked = [];
        foreach ($findings as $position => $finding) {
            $evolution = is_array($finding['evolution'] ?? null) ? $finding['evolution'] : [];
            $learnedScore = is_int($evolution['score'] ?? null) ? $evolution['score'] : 0;
            $ranked[] = [
                'finding' => $finding,
                'position' => $position,
                'score' => $learnedScore > 0 ? 2_000 + $learnedScore : self::findingScore($finding),
                'learned' => $learnedScore > 0,
            ];
        }
        usort(
            $ranked,
            static fn(array $left, array $right): int => $right['score'] <=> $left['score']
                ?: $left['position'] <=> $right['position'],
        );

        $prioritized = [];
        $unsupported = [];
        $buckets = [];
        $bucketOrder = [];
        foreach ($ranked as $item) {
            $finding = $item['finding'];
            if (($finding['verification_supported'] ?? true) !== true) {
                $unsupported[] = $finding;
                continue;
            }
            if ($item['learned']) {
                $prioritized[] = $finding;
                continue;
            }
            $bucket = is_string($finding['family'] ?? null)
                ? $finding['family']
                : (is_string($finding['issue_type'] ?? null) ? $finding['issue_type'] : 'finding');
            if (!isset($buckets[$bucket])) {
                $buckets[$bucket] = [];
                $bucketOrder[] = $bucket;
            }
            $buckets[$bucket][] = $finding;
        }
        $positions = [];
        do {
            $added = false;
            foreach ($bucketOrder as $bucket) {
                $position = $positions[$bucket] ?? 0;
                if (!isset($buckets[$bucket][$position])) {
                    continue;
                }
                $prioritized[] = $buckets[$bucket][$position];
                $positions[$bucket] = $position + 1;
                $added = true;
            }
        } while ($added);

        return [...$prioritized, ...$unsupported];
    }

    /**
     * @param array<string, mixed> $finding
     * @psalm-pure
     */
    private static function findingScore(array $finding): int
    {
        if (($finding['verification_supported'] ?? true) !== true) {
            return 0;
        }
        $type = is_string($finding['issue_type'] ?? null) ? $finding['issue_type'] : '';
        $score = self::WEIGHTS[$type] ?? 100;
        $input = is_array($finding['input'] ?? null) ? $finding['input'] : [];
        $endpoint = is_string($input['endpoint_file'] ?? null)
            ? $input['endpoint_file']
            : (is_string($finding['file'] ?? null) ? $finding['file'] : '');
        $endpoint = trim(strtolower(str_replace('\\', '/', $endpoint)), '/');
        if ($endpoint === '') {
            return $score;
        }
        if (substr_count($endpoint, '/') === 0) {
            $score += 100;
        }
        foreach (['public/', 'public_html/', 'web/', 'www/', 'htdocs/', 'html/'] as $documentRoot) {
            if (str_starts_with($endpoint, $documentRoot)) {
                $score += 120;
                break;
            }
        }
        $wrappedEndpoint = '/' . $endpoint . '/';
        foreach (['/src/', '/lib/', '/classes/', '/app/http/controllers/'] as $sourceDirectory) {
            if (str_contains($wrappedEndpoint, $sourceDirectory)) {
                $score -= 120;
                break;
            }
        }
        $testDirectories = ['/test/', '/tests/', '/spec/', '/fixture/', '/fixtures/', '/vendor/', '/node_modules/'];
        foreach ($testDirectories as $testDirectory) {
            if (str_contains($wrappedEndpoint, $testDirectory)) {
                $score -= 300;
                break;
            }
        }
        return max(0, $score);
    }
}
