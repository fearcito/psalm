<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use function array_map;
use function count;
use function is_array;
use function is_int;
use function is_string;
use function max;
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
            ];
        }
        usort(
            $ranked,
            static fn(array $left, array $right): int => $right['score'] <=> $left['score']
                ?: $left['position'] <=> $right['position'],
        );
        return array_map(static fn(array $item): array => $item['finding'], $ranked);
    }

    /**
     * @param array<string, mixed> $finding
     * @psalm-pure
     */
    private static function findingScore(array $finding): int
    {
        $type = is_string($finding['issue_type'] ?? null) ? $finding['issue_type'] : '';
        return self::WEIGHTS[$type] ?? 100;
    }
}
