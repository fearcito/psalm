<?php

declare(strict_types=1);

namespace Psalm\Tests\EndToEnd;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;

use function array_column;
use function bin2hex;
use function dirname;
use function hash_file;
use function json_decode;
use function random_bytes;
use function sort;
use function sys_get_temp_dir;

use const DIRECTORY_SEPARATOR;
use const JSON_THROW_ON_ERROR;
use const PHP_BINARY;

final class PsalmOnlineEndToEndTest extends TestCase
{
    use PsalmRunnerTrait;

    public function testOnlineExploitsAndFixesAllFourFamilies(): void
    {
        $fixture = __DIR__ . '/../fixtures/PsalmOnline';
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnline-' . bin2hex(random_bytes(8));
        $source = $workspace . DIRECTORY_SEPARATOR . 'source';
        $output = $source . DIRECTORY_SEPARATOR . 'runs' . DIRECTORY_SEPARATOR . 'psalm-online';
        $filesystem = new Filesystem();
        $filesystem->mirror($fixture, $source);
        $files = ['callable.php', 'include.php', 'shell.php', 'ssrf.php'];
        $originalHashes = [];
        foreach ($files as $file) {
            $originalHashes[$file] = hash_file('sha256', $source . DIRECTORY_SEPARATOR . $file);
        }

        try {
            $process = self::newProcess(
                [
                    PHP_BINARY,
                    $this->psalm,
                    'online',
                    '--repo=' . $source,
                    '--out=' . $output,
                    '--limit=1',
                    '--no-progress',
                ],
                dirname($this->psalm),
                self::agentEnvVarsToUnset(),
            );
            $process->mustRun();

            /** @var mixed $decoded */
            $decoded = json_decode($process->getOutput(), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($decoded);
            self::assertSame('psalm-online/v1', $decoded['schema'] ?? null);
            self::assertSame('completed', $decoded['status'] ?? null);
            self::assertSame(4, $decoded['summary']['static_findings'] ?? null);
            self::assertSame(4, $decoded['summary']['exploited'] ?? null);
            self::assertSame(4, $decoded['summary']['proven_fixes'] ?? null);
            self::assertSame([], $decoded['repository_errors'] ?? null);

            $findings = $decoded['findings'] ?? null;
            self::assertIsArray($findings);
            $families = array_column($findings, 'family');
            sort($families);
            self::assertSame([
                'code-execution',
                'local-file-inclusion',
                'os-command-execution',
                'server-side-request-forgery',
            ], $families);

            foreach ($findings as $finding) {
                self::assertIsArray($finding);
                self::assertTrue($finding['verification']['exploited'] ?? false);
                self::assertTrue($finding['verification']['causal_effect_observed'] ?? false);
                self::assertTrue($finding['verification']['benign_control_passed'] ?? false);
                self::assertTrue($finding['fix']['proven'] ?? false);
                self::assertTrue($finding['fix']['attack_blocked'] ?? false);
                self::assertTrue($finding['fix']['benign_control_passed'] ?? false);
                self::assertTrue($finding['fix']['restored_reproduction'] ?? false);
                self::assertNotSame('', $finding['fix']['patch'] ?? '');
                self::assertNotSame('', $finding['fix']['operator'] ?? '');
            }

            foreach ($originalHashes as $file => $hash) {
                self::assertSame($hash, hash_file('sha256', $source . DIRECTORY_SEPARATOR . $file));
            }
            self::assertSame('', $process->getErrorOutput());
        } finally {
            $filesystem->remove($workspace);
        }
    }
}
