<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use function array_keys;
use function is_array;
use function is_string;

/**
 * @internal
 * @psalm-immutable
 */
final class PublicReport
{
    /**
     * @param array<string, mixed> $document
     * @return array<string, mixed>
     * @psalm-pure
     */
    public static function sanitize(array $document): array
    {
        unset($document['artifacts']);
        if (is_array($document['diagnostics'] ?? null)) {
            foreach ($document['diagnostics'] as $index => $diagnostic) {
                if (!is_array($diagnostic)) {
                    continue;
                }
                unset($diagnostic['message'], $diagnostic['artifact']);
                $document['diagnostics'][$index] = $diagnostic;
            }
        }
        if (is_array($document['repository_errors'] ?? null)) {
            foreach ($document['repository_errors'] as $index => $error) {
                if (!is_array($error)) {
                    continue;
                }
                unset($error['error']);
                $document['repository_errors'][$index] = $error;
            }
        }
        $findings = $document['findings'] ?? null;
        if (!is_array($findings)) {
            return $document;
        }
        /** @var list<array<string, mixed>> $findings */
        foreach ($findings as $index => $finding) {
            $findings[$index] = self::finding($finding);
        }
        $document['findings'] = $findings;
        return $document;
    }

    /**
     * @param array<string, mixed> $finding
     * @return array<string, mixed>
     * @psalm-pure
     */
    private static function finding(array $finding): array
    {
        unset($finding['input'], $finding['sonnet_input']);
        $verification = self::object($finding['verification'] ?? null);
        if ($verification !== null) {
            $finding['verification'] = self::verification($verification);
        }
        $attempts = self::object($finding['verification_attempts'] ?? null);
        if ($attempts !== null) {
            foreach (array_keys($attempts) as $strategy) {
                $attempt = self::object($attempts[$strategy]);
                if ($attempt !== null) {
                    $attempts[$strategy] = self::verification($attempt);
                }
            }
            $finding['verification_attempts'] = $attempts;
        }
        $fix = self::object($finding['fix'] ?? null);
        if ($fix !== null) {
            $fixedVerification = self::object($fix['fixed_verification'] ?? null);
            if ($fixedVerification !== null) {
                $fix['fixed_verification'] = self::verification($fixedVerification);
            }
            $finding['fix'] = $fix;
        }
        return $finding;
    }

    /**
     * @param array<string, mixed> $verification
     * @return array<string, mixed>
     * @psalm-pure
     */
    private static function verification(array $verification): array
    {
        unset(
            $verification['attack_parameters'],
            $verification['control_parameters'],
            $verification['nonce'],
        );
        if (($verification['operational_failure'] ?? false) === true) {
            unset($verification['reason']);
        }
        if (is_array($verification['stack'] ?? null)) {
            unset(
                $verification['stack']['declared_build_failure'],
                $verification['stack']['declared_launch_failure'],
            );
        }
        if (is_array($verification['reflection'] ?? null)) {
            unset(
                $verification['reflection']['parameters'],
                $verification['reflection']['evidence'],
                $verification['reflection']['response'],
            );
        }
        $verification['proof'] = [
            'command_redacted' => true,
            'stdout' => self::fact('attack sink reached', $verification['attack_sink_reached'] ?? null)
                . "\n" . self::fact('causal effect observed', $verification['causal_effect_observed'] ?? null)
                . "\n" . self::fact('benign control passed', $verification['benign_control_passed'] ?? null),
            'output_safety' => 'verifier-facts',
        ];
        return $verification;
    }

    /** @psalm-pure */
    private static function fact(string $name, mixed $value): string
    {
        return $name . ': ' . ($value === true ? 'yes' : ($value === false ? 'no' : 'unknown'));
    }

    /**
     * @return array<string, mixed>|null
     * @psalm-pure
     */
    private static function object(mixed $value): ?array
    {
        if (!is_array($value)) {
            return null;
        }
        foreach (array_keys($value) as $key) {
            if (!is_string($key)) {
                return null;
            }
        }
        /** @var array<string, mixed> $value */
        return $value;
    }
}
