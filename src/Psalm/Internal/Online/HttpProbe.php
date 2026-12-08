<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Amp\Cancellation;
use Amp\CancelledException;
use Amp\CompositeCancellation;
use Amp\TimeoutCancellation;

use function Amp\ByteStream\buffer;
use function Amp\Socket\connect;

/** @internal */
final class HttpProbe
{
    public static function exchange(
        string $address,
        string $request,
        float $timeout,
        ?Cancellation $runCancellation = null,
    ): string {
        $timeoutCancellation = new TimeoutCancellation($timeout);
        $cancellation = $runCancellation === null
            ? $timeoutCancellation
            : new CompositeCancellation($timeoutCancellation, $runCancellation);
        try {
            $socket = connect($address, cancellation: $cancellation);
            $socket->write($request);
            $socket->end();

            return buffer($socket, $cancellation, 1_048_576);
        } catch (CancelledException $e) {
            $previous = $e->getPrevious();
            if ($previous instanceof RunDeadlineReached || $previous instanceof RunInterrupted) {
                throw $previous;
            }
            throw $e;
        }
    }
}
