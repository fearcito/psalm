<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Amp\ForbidCloning;
use Amp\ForbidSerialization;
use Amp\Sync\Lock;
use Amp\Sync\Semaphore;
use Override;
use Revolt\EventLoop;
use Revolt\EventLoop\Suspension;
use SplQueue;
use ValueError;

/** @internal */
final class AdjustableSemaphore implements Semaphore
{
    use ForbidCloning;
    use ForbidSerialization;

    private int $locks = 0;
    private ?int $interruptedSignal = null;
    private bool $deadlineReached = false;

    /** @var SplQueue<Suspension> */
    private readonly SplQueue $waiting;

    /** @psalm-capabilities read-props */
    public function __construct(private int $limit)
    {
        if ($limit < 1) {
            throw new ValueError('The number of locks must be greater than zero');
        }
        $this->waiting = new SplQueue();
    }

    #[Override]
    public function acquire(): Lock
    {
        if ($this->interruptedSignal !== null) {
            throw new RunInterrupted($this->interruptedSignal);
        }
        if ($this->deadlineReached) {
            throw new RunDeadlineReached('The psalm online run deadline was reached');
        }
        if ($this->locks < $this->limit) {
            $this->locks++;
            return $this->createLock();
        }

        $this->waiting->enqueue($suspension = EventLoop::getSuspension());
        $lock = $suspension->suspend();
        if (!$lock instanceof Lock) {
            throw new ValueError('The semaphore resumed without a lock');
        }
        return $lock;
    }

    public function interrupt(int $signal): void
    {
        $this->interruptedSignal = $signal;
        while (!$this->waiting->isEmpty()) {
            $this->waiting->dequeue()->throw(new RunInterrupted($signal));
        }
    }

    public function stopForDeadline(): void
    {
        $this->deadlineReached = true;
        while (!$this->waiting->isEmpty()) {
            $this->waiting->dequeue()->throw(
                new RunDeadlineReached('The psalm online run deadline was reached'),
            );
        }
    }

    public function setLimit(int $limit): void
    {
        if ($limit < 1) {
            throw new ValueError('The number of locks must be greater than zero');
        }
        $this->limit = $limit;
        $this->resumeWaiting();
    }

    public function limit(): int
    {
        return $this->limit;
    }

    private function release(): void
    {
        $this->locks--;
        $this->resumeWaiting();
    }

    private function resumeWaiting(): void
    {
        if ($this->interruptedSignal !== null || $this->deadlineReached) {
            return;
        }
        while ($this->locks < $this->limit && !$this->waiting->isEmpty()) {
            $this->locks++;
            $suspension = $this->waiting->dequeue();
            $suspension->resume($this->createLock());
        }
    }

    /** @psalm-capabilities read-props */
    private function createLock(): Lock
    {
        return new Lock($this->release(...));
    }
}
