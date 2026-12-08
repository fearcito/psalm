# Psalm CLI

Every option: `vendor/bin/psalm --help`.

Run Psalm on the PHP version CI uses: a Psalm installed in a tool directory (`tools/psalm`,
`bamarni/composer-bin-plugin`) has its own lock file and may need a newer PHP than the package.

## Online exploit and fix verification

`vendor/bin/psalm online --repo=PATH` scans a private copy and verifies supported security findings with causal
canaries and benign controls. It covers OS command execution, attacker-controlled callables, PHP code injection,
local file inclusion, SSRF, filesystem access, SQL and NoSQL injection, HTML/attribute/URL-scheme XSS, and PHP object
injection. When a deterministic fix operator exists, Psalm emits its patch only when the attack is blocked, the
control still works, and restoring the original reproduces the exploit.

The generated PHP adapter records a failed Composer installation and continues without the incomplete `vendor/`
directory, so self-contained endpoints remain verifiable. Psalm attempts an unavailable repository stack once and
links the remaining findings to that diagnostic. HTML text findings can use the deterministic escaping operator;
attribute and URL-scheme findings still require their context-specific operators.

Use repeated `--repo`, `--repos-file`, or GitHub discovery with `--since=72h --limit=20`. `--out` selects the
durable private artifact root; `--no-fix` only verifies; `--no-progress` keeps stderr empty. Stdout and `report.json`
use the redacted `psalm-online/v1` schema. Static candidates are durably queued before Psalm removes their checkout;
verification rematerializes the exact scanned revision when a lane is ready. Private raw evidence stays in `run.json`;
phase events, atomic checkpoints, bounded process logs, byte counts, hashes and exception stacks stay beside it. `--satori-sync` idempotently publishes
only locally reproduced findings whose fix also passed the full proof sandwich. The supplied repository is not
modified.

Use `--discovery-slices=N` when a long window can exceed GitHub Search's 1,000-result cap. Psalm gives each equal
time range its own query quota; `--limit` must be at least `N`. The output root also keeps only runtime-proven
exploit/fix recipes, which rank matching findings in later runs without changing deterministic verdicts.
Use `bin/psalm-online-dashboard --watch RUN_DIRECTORY` for separate static-scan and dynamic-verification rates,
lane capacity, outcomes, bottlenecks and activity. It observes `events.ndjson`; closing the view leaves the run alive.

Use `--static-only` to emit the same schema without executing repository code. Remote and discovered repositories
never run their Compose model against the Docker daemon; only an explicitly selected local path can use its Compose
file. A terminal state other than `completed` exits nonzero, including repository errors and the hard deadline.

Use `--run-minutes=N --run-drain-minutes=M` for a bounded discovery pass. The total includes the drain window; Psalm
stops admitting repositories when `M` minutes remain, finishes admitted work, and caps child processes at the hard
deadline. `--min-free-disk-gb=N` closes admission and drains active repositories if free disk reaches the configured
reserve. Completed checkouts and generated PHP workspace volumes are removed; the report retains the target,
revision, traces, proofs, process logs, and diagnostics needed to reproduce them. The JSON lists targets that were
discovered but not admitted. The production defaults are
`--static-parallel=2`, `--parallel-deterministic=10`, `--parallel-sonnet=2`, `--parallel-docker=12`, and
`--max-checkouts=24`. The checkout ceiling covers concurrent scans and rematerialized verification work; a verification
backlog does not stop new static scans. High-impact families are verified first. Sonnet only ranks findings and proposes bounded GET/POST request shapes; deterministic payloads,
sink instrumentation, oracles, and controls decide every result. Set `--parallel-sonnet=0` to disable that lane.
Only public discovery uses Sonnet by default. `--sonnet-explicit-targets` opts explicitly supplied source into it.

## Output formats

| `--output-format=` | For |
|---|---|
| `compact` | iterating: one line per issue |
| `console` | snippets and the source → sink path of `SECURITY` findings |
| `count` | issue type → count, the size of a cleanup |
| `json-summary` | counts per type plus mixed / total expressions, as JSON |
| `by-issue-level` | sorted by the `errorLevel` from which each type is an error, for raising the level |
| `json` | every field of every issue, `taint_trace` included |
| `github`, `sarif`, `checkstyle`, `junit`, `codeclimate`, … | CI integrations |

`--report=FILE` writes a second report in the format of the file's extension (`.json`, `.sarif`,
`checkstyle.xml`, …) next to the output on stdout; `scripts/summary.php` reads the JSON one. Add
`--report-issues=IssueA,IssueB` to limit that file without filtering analysis or stdout.

## Cache and speed

- Psalm caches results and re-analyses only the files that changed and the files that depend on them.
  `--no-diff` re-analyses every file, `--no-cache` runs without the cache, `--clear-cache` deletes it.
- `--no-taint-analysis` skips taint analysis, for a faster run with less memory while iterating. Some type
  issues are only reported with taint analysis on, so the final run goes without it.
- Threads: one per CPU core by default, `--threads=N` to change it. Always one on Windows and without the
  `pcntl` extension, whatever the flag says.

## Seeing more

- `--show-info=true` adds the issues the configured `errorLevel` doesn't count as errors, and `Trace` output.
  Useful for one file or before raising the level; for a whole project it is mostly noise.
- `--stats` (with `--output-format=console`) prints the share of expressions with a known type per file:
  the files with the most `mixed` are where typing pays off first. `--min-type-coverage=95` fails the run
  (exit `2`) when the share of the whole project drops below 95 %.
- `--php-version=8.3` analyses for another PHP version than the one in `composer.json`.

## Finding code

- `--find-references-to=` lists where a class (`App\Foo`), method (`App\Foo::bar`), property
  (`'App\Foo::$bar'`) or function (`App\baz`) is used.
- `--find-unused-psalm-suppress` reports suppressions that hide nothing.
- Unused code is reported by default (`findUnusedCode`); a run on single files skips it.
