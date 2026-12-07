<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use Amp\CancelledException;
use Amp\Ipc\IpcServer;
use Amp\Ipc\Sync\ChannelException;
use Amp\Ipc\Sync\ChannelledSocket;
use Amp\Ipc\Sync\SerializationException;
use Amp\Serialization\PassthroughSerializer;
use SplObjectStorage;
use Throwable;

use function Amp\async;
use function chmod;
use function dirname;
use function hash;
use function is_array;
use function is_dir;
use function is_int;
use function is_string;
use function json_decode;
use function json_encode;
use function rmdir;
use function substr;
use function sys_get_temp_dir;

use const JSON_THROW_ON_ERROR;
use const PHP_OS_FAMILY;

/** @internal */
final class OnlineControl
{
    private const MAX_MESSAGE = 4_096;
    private const MAX_LIMIT = 64;

    /** @var SplObjectStorage<ChannelledSocket, null> */
    private readonly SplObjectStorage $clients;

    /**
     * @param array<string, AdjustableSemaphore> $semaphores
     * @psalm-capabilities read-props
     */
    private function __construct(
        private readonly IpcServer $server,
        private readonly array $semaphores,
        private readonly RunRecorder $recorder,
        private readonly string $socketDirectory,
    ) {
        $this->clients = new SplObjectStorage();
    }

    /** @param array<string, AdjustableSemaphore> $semaphores */
    public static function listen(string $runDirectory, array $semaphores, RunRecorder $recorder): self
    {
        $path = self::socketPath($runDirectory);
        $socketDirectory = dirname($path);
        RepositoryManager::makeDirectory($socketDirectory);
        chmod($socketDirectory, 0700);
        $server = new IpcServer(
            $path,
            IpcServer::TYPE_UNIX,
            new PassthroughSerializer(),
            self::MAX_MESSAGE,
            0600,
        );
        $server->unreference();
        $control = new self($server, $semaphores, $recorder, $socketDirectory);
        $recorder->event('control.ready', [
            'socket' => $path,
            'limits' => $control->limits(),
        ]);
        async($control->accept(...))->ignore();
        return $control;
    }

    public function close(): void
    {
        $this->server->close();
        foreach ($this->clients as $client) {
            $client->disconnect();
        }
        if (is_dir($this->socketDirectory) && !rmdir($this->socketDirectory)) {
            $this->recorder->event('control.cleanup_failed', ['directory' => $this->socketDirectory]);
        }
    }

    /** @psalm-impure */
    public static function socketPath(string $runDirectory): string
    {
        $temporaryDirectory = PHP_OS_FAMILY === 'Windows' ? sys_get_temp_dir() : '/tmp';
        return $temporaryDirectory . '/psalm-online-control-'
            . substr(hash('sha256', $runDirectory), 0, 24) . '/control.sock';
    }

    /**
     * @return array<string, int>
     * @psalm-capabilities read-props
     */
    public function limits(): array
    {
        $limits = [];
        foreach ($this->semaphores as $lane => $semaphore) {
            $limits[$lane] = $semaphore->limit();
        }
        return $limits;
    }

    private function accept(): void
    {
        while ($client = $this->server->accept()) {
            $this->clients->offsetSet($client);
            async($this->serve(...), $client)->ignore();
        }
    }

    private function serve(ChannelledSocket $client): void
    {
        try {
            /** @var mixed $message */
            $message = $client->receive();
            if (!is_string($message)) {
                return;
            }
            $client->send($this->apply($message));
        } catch (ChannelException|SerializationException|CancelledException) {
        } finally {
            $client->disconnect();
            $this->clients->offsetUnset($client);
        }
    }

    private function apply(string $message): string
    {
        try {
            /** @var mixed $decoded */
            $decoded = json_decode($message, true, 8, JSON_THROW_ON_ERROR);
            if (!is_array($decoded)
                || !is_string($decoded['lane'] ?? null)
                || !is_int($decoded['limit'] ?? null)
            ) {
                return self::response(['ok' => false, 'error' => 'expected lane and integer limit']);
            }
            $lane = $decoded['lane'];
            $limit = $decoded['limit'];
            $semaphore = $this->semaphores[$lane] ?? null;
            if ($semaphore === null) {
                return self::response(['ok' => false, 'error' => 'unknown lane']);
            }
            if ($limit < 1 || $limit > self::MAX_LIMIT) {
                return self::response(['ok' => false, 'error' => 'limit must be between 1 and 64']);
            }
            $previous = $semaphore->limit();
            $semaphore->setLimit($limit);
            $limits = $this->limits();
            $this->recorder->event('concurrency.changed', [
                'lane' => $lane,
                'previous_limit' => $previous,
                'limit' => $limit,
                'limits' => $limits,
            ]);
            return self::response(['ok' => true, 'limits' => $limits]);
        } catch (Throwable $error) {
            return self::response(['ok' => false, 'error' => $error->getMessage()]);
        }
    }

    /**
     * @param array<string, mixed> $response
     * @psalm-pure
     */
    private static function response(array $response): string
    {
        return json_encode($response, JSON_THROW_ON_ERROR);
    }
}
