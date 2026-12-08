# Running Psalm

Once you've set up your config file, you can run Psalm from your project's root directory with
```bash
./vendor/bin/psalm
```

and Psalm will scan all files in the project referenced by `<projectFiles>`.

If you want to run on specific files, use
```bash
./vendor/bin/psalm file1.php [file2.php...]
```

## Command-line options

Run with `--help` to see a list of options that Psalm supports.

## Output format

`--output-format` picks the format printed on stdout. Without it Psalm prints `console`, or `compact` (one line per issue, no snippets) when an AI coding agent is driving the shell (see [Running Psalm from AI coding agents](ai_agents.md)):

```
ERROR src/Foo.php:12:5 InvalidReturnType: The declared return type 'string' for foo is incorrect, got 'int'
```

An explicit `--output-format` always wins, and `--report=FILE` is not affected:

```bash
./vendor/bin/psalm --output-format=console
```

Use `--report-issues=InvalidReturnType,PossiblyNullReference` with `--report=FILE` to keep only those issue
types in the report file. Psalm still analyzes and prints every configured issue on stdout.

## Explaining an issue

`--explain` prints the documentation of an issue: what it means, an example and how to fix it. It takes an issue type, a shortcode (the number in the `https://psalm.dev/083` link behind each reported issue) or a psalm.dev link, works offline and needs no config file:

```bash
./vendor/bin/psalm --explain=PossiblyNullReference
./vendor/bin/psalm --explain=83
./vendor/bin/psalm --explain=https://psalm.dev/083
```

All three print the same Markdown page and exit with status `0`. For an unknown issue Psalm prints `Unknown issue: …` to stderr and exits with status `1`.

## Reproducing and fixing exploitable findings

`psalm online` turns supported security-analysis findings into runtime proofs and proven patches. It scans a
private checkout, verifies an attacker-controlled effect with a per-run canary and a benign control, applies a
typed deterministic fix, verifies that the attack is blocked while the control still works, then restores the
original and reproduces the attack again. The source repository is never modified.

```bash
./vendor/bin/psalm online --repo=. --out=./runs/psalm-online
./vendor/bin/psalm online --repo=owner/repository --no-progress
./vendor/bin/psalm online --repo=. --static-only --no-progress
./vendor/bin/psalm online --since=72h --limit=20
./vendor/bin/psalm online --since=1h --limit=100 --satori-sync
./vendor/bin/psalm online --since=72h --limit=1000 --run-minutes=60 --run-drain-minutes=45
./vendor/bin/psalm online --since=168h --discovery-slices=168 --limit=20000
./vendor/bin/psalm online --parallel-deterministic=10 --parallel-sonnet=2 --parallel-docker=12
./vendor/bin/psalm online --min-free-disk-gb=100
./bin/psalm-online-dashboard --watch ./runs/psalm-online/runs/RUN_ID
```

With no `--repo` or `--repos-file`, discovery selects recently updated public PHP repositories through the
GitHub CLI. `--discovery-slices` partitions a large window into equal time ranges, so each range gets its own
GitHub Search quota instead of silently losing everything after the API's first 1,000 results. The limit must be
at least the number of slices. The final stdout document and `report.json` use the redacted `psalm-online/v1` JSON schema, while
progress goes to stderr. Psalm removes the static checkout after recording candidates, then materializes the exact
scanned revision only when a verification lane is ready. The run directory retains the durable candidate queue,
repository and revision, proof artifacts, patches, bounded process logs, full `run.json`, append-only
`events.ndjson`, and the atomically replaced `run.partial.json`.
`--static-only` emits the same schema without executing repository code, for disposable scanners that do not have
an isolated Docker daemon.

`psalm-online-dashboard --watch` renders the structured events of a running or completed pass as a live terminal
dashboard. It shows separate static-scan and dynamic-verification rates, CPU, RAM, free disk, lane and Docker
capacity, verified exploits, proven fixes, failure and timeout counts, yields, the current bottleneck, and recent activity. Closing the dashboard does not stop
the research process.

For a local repository selected by path, Psalm can run the application with its Compose file or Dockerfile. Remote
and discovered repositories cannot supply Compose privileges, host mounts, namespaces, devices, or capabilities;
Psalm ignores their Compose file and uses a constrained Dockerfile or generated PHP adapter instead. If there is no
usable declared image, Psalm generates an Apache container on the newest PHP version that still has every core
function the code calls (5.6 for `mysql_*()`, 7.4 for `each()`). The stack's `strategy` says which one ran.
When `composer.json` requires PHP, the generated runtime uses the newest supported release that satisfies it. If
Composer cannot install the declared dependencies, Psalm records the failure in the proof and still starts the
generated stack so self-contained endpoints can be verified. A stack failure is attempted once per repository;
later findings reference its diagnostic instead of repeating the same build.

Runtime verification covers OS command execution (`TaintedShell`), attacker-controlled callables
(`TaintedCallable`), PHP code injection (`TaintedEval`), local file inclusion (`TaintedInclude`), SSRF
(`TaintedSSRF`), filesystem access (`TaintedFile`), SQL and NoSQL injection (`TaintedSql`, `TaintedNosql`), three
XSS contexts (`TaintedHtml`, `TaintedHtmlAttribute`, `TaintedUrlScheme`), and PHP object injection
(`TaintedUnserialize`). SQL and NoSQL verdicts require a stable attack/control differential; XSS verdicts require a
nonce-bound callback from an isolated browser. Deterministic fixes include HTML text escaping, including traced
`var_dump()` output, in addition to the original command, callable, include, and SSRF operators. A fix is marked
`proven` only after the exploit/fix/restore proof sandwich passes. `--satori-sync` creates
private Satori issues only for findings that have both a reproduced exploit and a proven fix. Synchronization is
idempotent for a repository, revision, evidence fingerprint, and patch. Use `psalm online --help` for all options.

Online runs up to two one-thread static scans concurrently by default. Static scanning continues independently of
the slower verification backlog: each scan persists its candidates and releases its checkout. A priority queue sends
code execution, unsafe deserialization, injection, filesystem/SSRF and XSS candidates to ten deterministic lanes and
two Sonnet-assisted lanes under a shared twelve-session Docker ceiling. Sonnet
can only rank findings and propose a bounded GET/POST request shape; Psalm still generates every payload and accepts
only its own sink marker, effect oracle, and negative control. `--static-parallel`, `--parallel-deterministic`,
`--parallel-sonnet`, `--parallel-docker`, and `--max-checkouts` set the ceilings across scanning and rematerialized
verification checkouts. Set `--parallel-sonnet=0` to disable
model-assisted ranking. Sonnet is enabled by default only for public discovery; explicitly supplied repositories stay
deterministic unless `--sonnet-explicit-targets` opts in to sending their bounded source excerpts to the model.
Runtime-proven exploit and fix recipes persist under the output root and rank matching findings in later runs. Failed
attempts do not teach the ranker, and deterministic canaries, controls, and the proof sandwich still decide every verdict.

For a bounded production pass, `--run-minutes` includes the drain window. Psalm stops admitting repositories when
`--run-drain-minutes` remain, lets admitted repositories finish, and caps child processes at the hard deadline. The
final JSON records repositories that were not admitted.
`--min-free-disk-gb` also closes admission and drains active repositories before the filesystem reaches its safety
reserve. Generated PHP stacks use an ephemeral Docker volume instead of building a repository image per finding.
The terminal status is `completed`, `completed-with-errors`, `deadline-reached`, `interrupted`, or `failed`. Only
`completed` exits with status `0`; this prevents an incomplete empty report from being imported as a clean scan.

## Statistics

At the end of a run Psalm prints (except [for an AI agent](ai_agents.md#what-changes-under-an-agent)) how long it took, how much memory it used and how much of the code it could infer types for, plus the output of `--stats` and [`--debug-performance`](performance.md) if you give them. With any output format other than `console`, `phpstorm` and `github` (`json`, `checkstyle`, `sarif`, …) this goes to stderr, so that stdout stays the report; `--no-progress` leaves stderr empty.

## Exit status

Psalm exits with status `0` when it successfully completed and found no issues,
`1` when there was a problem running Psalm and `2` when it completed
successfully but found issues or the [type coverage](#minimum-type-coverage) is
below the minimum. Any exit status apart from those indicates some internal problem.

## Minimum type coverage

`--min-type-coverage` (or the [`minTypeCoverage`](configuration.md#mintypecoverage) config attribute) makes Psalm exit with status `2` when the type coverage is below the given percentage:

```bash
./vendor/bin/psalm --min-type-coverage=95
# STDERR: Type coverage 93.41% is below the minimum of 95.00%
```

Type coverage is the number in Psalm's summary line and on [Shepherd](#shepherd): the share of expressions whose inferred type is not `mixed`. Files in a `<directory ignoreTypeStats="true">` aren't counted.

Only full runs are checked: the option can't be combined with file paths, `--set-baseline` or `--update-baseline`, and the config attribute is skipped on such runs.

## Shepherd

[Shepherd](https://shepherd.dev) is a free service for public GitHub projects that stores the results of your CI Psalm runs and shows your type coverage over time, with README badges.

Add `--shepherd` to the Psalm command that runs in CI:

```bash
./vendor/bin/psalm --shepherd
```

The coverage history and the badges use the runs on the default branch of your repository. Psalm reports to Shepherd from GitHub Actions and other popular CI services, and from any other CI when the checkout has a GitHub remote.

See [Using Shepherd](shepherd.md) for badges, what is sent, and how to send reports to your own endpoint.

## Finding out why Psalm is slow

`--debug-performance` (or `--profile`) prints the stages of a run, the slowest files and the hottest statements and functions. `--debug-performance=PATH` also writes the measurements as JSON (the path needs the `=`):

```bash
./vendor/bin/psalm --no-cache --debug-performance=psalm-perf.json
```

See [Finding out why Psalm is slow](performance.md) for how to read the profile.

## Running Psalm faster

To run Psalm up to 50% faster, use the [official docker image](https://psalm.dev/docs/running_psalm/installation/#docker-image).  

Psalm also has a couple of command-line options that will result in faster builds:

- `--threads=[n|auto]` to run Psalm’s analysis in a number of threads (`auto`, the default, uses one per CPU core)
- `--diff` which only checks files you’ve updated since the last run (and their dependents).

In Psalm 4 `--diff` is turned on by default (you can disable it with `--no-diff`).

Data from the last run is stored in the *cache directory*, which may be set in [configuration](./configuration.md).
If you are running Psalm on a build server, you may want to configure the server to ensure that the cache directory
is preserved between runs.

Running them together (e.g. `--threads=8 --diff`) will result in the fastest possible Psalm run.

### Consolidating the cache

`--consolidate-cache` merges the cache entries of the project into an index and a data file per cache, without analysing anything.
On a build server this means saving and restoring a handful of files instead of tens of thousands.

```bash
# restore the cache directory with your CI's cache step
vendor/bin/psalm                      # analyses, writes cache entries as separate files
vendor/bin/psalm --consolidate-cache  # no analysis: merges them into an index and a data file per cache
# save the cache directory with your CI's cache step
```

A run reads the index of a consolidated cache and then only the entries it needs.
Entries written by later runs are stored as separate files again, so consolidate after the last run before saving the cache.
With `ext-zstd` the consolidated cache is compressed with a dictionary made from its entries, which makes it about a third smaller than the separate entries.
With another compressor it takes more disk space than the separate files, because each entry stays compressed on its own.

## Reviewing issues in your IDE of choice

Psalm now offers a `psalm-review` tool which allows you to manually review issues one by one in your favorite IDE.  

```bash
./vendor/bin/psalm-review report.json [code|phpstorm|code-server] [ inv|rev|[~-]IssueType1 ] [ [~-]IssueType2 ] ...
```

The tool may also be run using the main `psalm` entry point, useful for example when working with the phar:

```bash
./vendor/bin/psalm.phar --review report.json [code|phpstorm|code-server] [ inv|rev|[~-]IssueType1 ] [ [~-]IssueType2 ] ...
```

`psalm-review` parses the Psalm JSON report in report.json (generated using `vendor/bin/psalm --report=report.json`) and opens the specified IDE at the line and column of the issue, one by one for all issues; press enter to go to the next issue, `q` to quit.

The IDE argument is optional when running inside a supported IDE's integrated terminal — PhpStorm, VS Code, and code-server are auto-detected via environment variables. When running from an external terminal, the IDE must be specified explicitly.

The extra arguments may be used to filter only for issues of the specified types, or for all issues except the specified types (with the `~` or `-` inversion).  

The `rev` or `inv` keywords may be used to start from the end of the report instead of at the beginning.  
