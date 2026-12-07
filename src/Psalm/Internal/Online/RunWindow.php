<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Closure;
use InvalidArgumentException;

use function hrtime;
use function max;
use function min;
use function round;

/** @internal */
final class RunWindow
{
    private readonly int $startedAt;

    /** @var Closure(): int */
    private readonly Closure $clock;

    /** @param (Closure(): int)|null $clock */
    public function __construct(
        public readonly int $totalSeconds,
        public readonly int $drainSeconds,
        ?Closure $clock = null,
    ) {
        if ($totalSeconds < 1 || $drainSeconds < 1 || $drainSeconds >= $totalSeconds) {
            throw new InvalidArgumentException(
                'The run and drain must be positive, and the drain shorter than the run',
            );
        }

        $this->clock = $clock ?? static fn(): int => hrtime(true);
        $this->startedAt = ($this->clock)();
    }

    public static function fromMinutes(int $totalMinutes, int $drainMinutes): self
    {
        return new self($totalMinutes * 60, $drainMinutes * 60);
    }

    public function admissionClosed(): bool
    {
        return $this->elapsedSeconds() >= $this->totalSeconds - $this->drainSeconds;
    }

    public function expired(): bool
    {
        return $this->elapsedSeconds() >= $this->totalSeconds;
    }

    public function remainingSeconds(): float
    {
        return max(0.0, (float) $this->totalSeconds - $this->elapsedSeconds());
    }

    public function limitTimeout(int $timeout): float
    {
        $remaining = $this->remainingSeconds();
        if ($remaining <= 0.0) {
            throw new RunDeadlineReached('The psalm online run deadline was reached');
        }

        return min($timeout, $remaining);
    }

    /** @return array<string, int|float|bool> */
    public function metadata(): array
    {
        return [
            'total_seconds' => $this->totalSeconds,
            'drain_seconds' => $this->drainSeconds,
            'elapsed_seconds' => round($this->elapsedSeconds(), 3),
            'admission_closed' => $this->admissionClosed(),
            'deadline_reached' => $this->expired(),
        ];
    }

    private function elapsedSeconds(): float
    {
        return (($this->clock)() - $this->startedAt) / 1_000_000_000;
    }
}
