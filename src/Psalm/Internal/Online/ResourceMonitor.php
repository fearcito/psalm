<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Amp\CancelledException;
use Amp\DeferredCancellation;
use Amp\Future;
use Closure;

use function Amp\async;
use function Amp\delay;
use function array_map;
use function array_sum;
use function count;
use function disk_free_space;
use function disk_total_space;
use function file_get_contents;
use function is_readable;
use function max;
use function min;
use function preg_match;
use function preg_split;
use function trim;

/** @internal */
final class ResourceMonitor
{
    private readonly DeferredCancellation $cancellation;
    /** @var Future<void>|null */
    private ?Future $future = null;

    /** @var array{idle: int, total: int}|null */
    private ?array $previousCpu = null;

    /** @param Closure(): array<string, int> $limits */
    public function __construct(
        private readonly RunRecorder $recorder,
        private readonly Closure $limits,
        private readonly string $diskPath,
        private readonly int $minimumFreeDiskBytes,
    ) {
        $this->cancellation = new DeferredCancellation();
    }

    public function start(): void
    {
        $this->future = async(function (): void {
            try {
                while (true) {
                    $this->sample();
                    delay(5.0, true, $this->cancellation->getCancellation());
                }
            } catch (CancelledException) {
            }
        });
    }

    public function stop(): void
    {
        $this->cancellation->cancel();
        $this->future?->await();
    }

    /**
     * @return array{idle: int, total: int}|null
     * @psalm-pure
     */
    public static function cpuTimes(string $stat): ?array
    {
        if (preg_match('/^cpu\s+([0-9 ]+)$/m', $stat, $matches) !== 1 || !isset($matches[1])) {
            return null;
        }
        $values = array_map(
            static fn(string $value): int => (int) $value,
            preg_split('/\s+/', trim($matches[1])) ?: [],
        );
        if (count($values) < 5) {
            return null;
        }
        return [
            'idle' => $values[3] + $values[4],
            'total' => array_sum($values),
        ];
    }

    /** @psalm-pure */
    public static function memoryUsage(string $meminfo): ?float
    {
        if (preg_match('/^MemTotal:\s+(\d+)/m', $meminfo, $total) !== 1
            || preg_match('/^MemAvailable:\s+(\d+)/m', $meminfo, $available) !== 1
            || !isset($total[1], $available[1])
            || (int) $total[1] === 0
        ) {
            return null;
        }
        return min(1.0, max(0.0, 1.0 - (float) $available[1] / (float) $total[1]));
    }

    /** @psalm-pure */
    public static function diskUsage(float $total, float $free): ?float
    {
        if ($total <= 0.0 || $free < 0.0) {
            return null;
        }
        return min(1.0, max(0.0, 1.0 - $free / $total));
    }

    public function hasDiskCapacity(): bool
    {
        $free = disk_free_space($this->diskPath);
        return $free === false || $free >= $this->minimumFreeDiskBytes;
    }

    private function sample(): void
    {
        $stat = is_readable('/proc/stat') ? file_get_contents('/proc/stat') : false;
        $meminfo = is_readable('/proc/meminfo') ? file_get_contents('/proc/meminfo') : false;
        $currentCpu = $stat === false ? null : self::cpuTimes($stat);
        $cpu = null;
        if ($currentCpu !== null && $this->previousCpu !== null) {
            $total = $currentCpu['total'] - $this->previousCpu['total'];
            $idle = $currentCpu['idle'] - $this->previousCpu['idle'];
            $cpu = $total > 0 ? min(1.0, max(0.0, 1.0 - (float) $idle / (float) $total)) : null;
        }
        $this->previousCpu = $currentCpu;
        $diskFree = disk_free_space($this->diskPath);
        $diskTotal = disk_total_space($this->diskPath);
        $this->recorder->event('resources', [
            'cpu' => $cpu,
            'memory' => $meminfo === false ? null : self::memoryUsage($meminfo),
            'disk_free_bytes' => $diskFree === false ? null : (int) $diskFree,
            'disk_total_bytes' => $diskTotal === false ? null : (int) $diskTotal,
            'disk' => $diskFree === false || $diskTotal === false
                ? null
                : self::diskUsage($diskTotal, $diskFree),
            'disk_capacity_available' => $diskFree === false || $diskFree >= $this->minimumFreeDiskBytes,
            'limits' => ($this->limits)(),
        ]);
    }
}
