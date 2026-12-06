<?php

declare(strict_types=1);

namespace Psalm\Tests\EndToEnd;

use PHPUnit\Framework\TestCase;
use Psalm\Internal\Online\Options;
use Psalm\Internal\Online\ProcessRunner;
use Psalm\Internal\Online\SatoriSynchronizer;
use Symfony\Component\Filesystem\Filesystem;

use function array_column;
use function array_unique;
use function bin2hex;
use function chmod;
use function dirname;
use function file_put_contents;
use function hash_file;
use function is_array;
use function is_string;
use function json_decode;
use function random_bytes;
use function sort;
use function str_repeat;
use function str_replace;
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
        $files = ['callable.php', 'include.php', 'shell.php', 'shell-traced.php', 'ssrf.php'];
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
            self::assertSame(5, $decoded['summary']['static_findings'] ?? null);
            self::assertSame(5, $decoded['summary']['exploited'] ?? null);
            self::assertSame(5, $decoded['summary']['proven_fixes'] ?? null);
            self::assertSame([], $decoded['repository_errors'] ?? null);

            $findings = $decoded['findings'] ?? null;
            self::assertIsArray($findings);
            $families = array_unique(array_column($findings, 'family'));
            sort($families);
            self::assertSame([
                'code-execution',
                'local-file-inclusion',
                'os-command-execution',
                'server-side-request-forgery',
            ], $families);

            foreach ($findings as $finding) {
                if (!is_array($finding)) {
                    self::fail('Psalm online finding must be an object');
                }
                $verification = $finding['verification'] ?? null;
                if (!is_array($verification)) {
                    self::fail('Psalm online finding must contain verification');
                }
                $stack = $verification['stack'] ?? null;
                $proof = $verification['proof'] ?? null;
                if (!is_array($stack) || !is_array($proof)) {
                    self::fail('Psalm online verification must contain its stack and proof');
                }
                $affected = is_string($finding['affected'] ?? null) ? $finding['affected'] : '';
                $proofCommand = is_string($proof['command'] ?? null) ? $proof['command'] : '';
                $proofOutput = is_string($proof['stdout'] ?? null) ? $proof['stdout'] : '';
                $family = is_string($finding['family'] ?? null) ? $finding['family'] : '';
                self::assertTrue($verification['exploited'] ?? false);
                self::assertTrue($verification['causal_effect_observed'] ?? false);
                self::assertTrue($verification['benign_control_passed'] ?? false);
                self::assertFalse($verification['control_effect_observed'] ?? true);
                self::assertSame('compose', $stack['strategy'] ?? null);
                self::assertStringContainsString('[1]', $affected);
                self::assertStringContainsString('[2]', $affected);
                self::assertStringContainsString('VULNERABLE:', $affected);
                self::assertStringContainsString('--data-urlencode', $proofCommand);
                self::assertSame('oracle-proof', $proof['output_safety'] ?? null);
                self::assertStringContainsString('=== Raw sandbox evidence ===', $proofOutput);
                self::assertStringContainsString('=== Verification facts ===', $proofOutput);
                self::assertStringContainsString('=== Raw HTTP response (bounded to 8000 bytes) ===', $proofOutput);
                self::assertStringContainsString('benign control produced attack artifact: no', $proofOutput);
                match ($family) {
                    'os-command-execution' => self::assertStringContainsString('id >', $proofCommand),
                    'code-execution' => self::assertStringContainsString('psalm_online_callable_', $proofCommand),
                    'local-file-inclusion' => self::assertStringContainsString('/psalm-online-proof/include-', $proofCommand),
                    'server-side-request-forgery' => self::assertStringContainsString(
                        'http://psalm-online-callback:8080/',
                        $proofCommand,
                    ),
                    default => self::fail('Unexpected Psalm online family'),
                };
                if ($family === 'os-command-execution') {
                    self::assertStringContainsString('uid=', $proofOutput);
                    self::assertStringContainsString('gid=', $proofOutput);
                }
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

    public function testOnlineSynchronizesVerifiedFindingsToSatori(): void
    {
        $workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PsalmOnlineSync-' . bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($workspace);
        $cli = $workspace . DIRECTORY_SEPARATOR . 'satori-v2';
        $synced = $workspace . DIRECTORY_SEPARATOR . 'synced';
        $confirmed = $workspace . DIRECTORY_SEPARATOR . 'confirmed';
        $script = <<<'SH'
#!/bin/sh
set -eu
case " $* " in
  *" issue psalm-issue status TP "*)
    : > "__CONFIRMED__"
    ;;
  *" issues psalm-report "*)
    STATUS=OPEN
    if [ -f "__CONFIRMED__" ]; then STATUS=TP; fi
    printf '{"items":[{"id":"psalm-issue","status":"%s","source":"TOOL","exploitability":"EXPLOITABLE","repository":"acme/app"}]}\n' "$STATUS"
    ;;
  *" reports search "*)
    if [ -f "__SYNCED__" ]; then
      printf '%s\n' '{"items":[{"id":"psalm-report"}]}'
    else
      printf '%s\n' 'No reports found.'
    fi
    ;;
  *" local "*)
    : > "__SYNCED__"
    printf '%s\n' '{"id":"psalm-report"}'
    ;;
  *)
    printf 'unexpected command: %s\n' "$*" >&2
    exit 2
    ;;
esac
SH;
        $script = str_replace(['__SYNCED__', '__CONFIRMED__'], [$synced, $confirmed], $script);
        file_put_contents($cli, $script);
        chmod($cli, 0700);

        try {
            $options = Options::parse([
                'psalm',
                'online',
                '--satori-sync',
                '--satori-cli=' . $cli,
                '--no-progress',
            ]);
            $finding = [
                'fingerprint' => 'psalm-fingerprint',
                'repository' => 'https://github.com/acme/app.git',
                'revision' => str_repeat('a', 40),
                'verification' => ['exploited' => true],
                'fix' => ['proven' => true, 'patch' => "--- a/a.php\n+++ b/a.php\n"],
            ];
            $result = (new SatoriSynchronizer(new ProcessRunner()))->synchronize(
                ['findings' => [$finding]],
                $workspace,
                $options,
            );

            self::assertSame('synchronized', $result[0]['status'] ?? null);
            self::assertSame('psalm-report', $result[0]['execution_id'] ?? null);
            self::assertSame(['psalm-issue'], $result[0]['issue_ids'] ?? null);
            self::assertFileExists($synced);
            self::assertFileExists($confirmed);
        } finally {
            $filesystem->remove($workspace);
        }
    }
}
