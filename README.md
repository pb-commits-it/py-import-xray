# py-import-xray

Offline, zero-dependency Rust analyzer for Python import-time completion traces.
Supports single-stream reporting (`report`), differential comparisons (`diff`),
heaviest-chain and package-rollup diagnostics (`analyze`), deterministic CI
budget gates (`check`), and SARIF, folded-stack, and pure-ASCII SVG (`export`).

`cpy314-post/1` names the grammar below, **not** a producer or a compatibility
claim. Real CPython 3.14.0 trace formatting, cache spelling and placement,
and loader behavior are **unverified**. In particular, `cached` in both
columns is hypothetical until actually witnessed. A sample with no such
row would not confirm it. Matching input does not establish version,
completeness, serial execution or successful imports.

## Architecture

![py-import-xray v0.2.0 architecture](docs/plates/v02-architecture.svg)

![Sample b.trace import icicle](docs/plates/sample-icicle.svg)

## Dialects and Empirical Scope

- **`cpy314-post/1`**: Synthetic v0.1 grammar (default for `report` when
  `--format` is omitted, keeping v0.1 output byte-for-byte compatible). Accepts
  `cached | cached` rows and enforces exact v0.1 bounds (`262,144` bytes,
  `2,048` rows, `512`-byte lines, depth `0..=32`, `128`-byte names, strict
  `[A-Za-z_][A-Za-z0-9_]*` dot-separated identifiers, no noise lines, LF only).
- **`cpy3-importtime/1`**: Grammar **observed on CPython 3.12.3 `-X importtime`
  (level 1) on `x86_64` Linux**. Accepts dot-separated `[A-Za-z0-9_\-]+` module
  components (such as `_sysconfigdata__x86_64-linux-gnu`) up to `256` bytes,
  CRLF or LF line endings, and clean UTF-8 stderr noise lines containing zero
  occurrences of `import time:`. Rejects `cached | cached` with `E_ROW`, fails
  closed with `E_ROW` whenever `import time:` appears at column `> 0` (glued
  partial stderr writes), rejects NUL/bare CR/invalid UTF-8 in noise lines with
  `E_BYTE`, and rejects PEP 3131 non-ASCII Python module names with `E_BYTE`.
- **`auto`** (default for `diff`, `analyze`, `check`, and `export`): Routes any
  trace containing a `cached | cached` row strictly to `cpy314-post/1` while
  enforcing every v0.1 bound (out-of-grammar input is never labelled
  `cpy314-post/1`). Traces without `cached | cached` rows parse as
  `cpy3-importtime/1`.
- **CPython 3.14 `-X importtime=2` disclosure**: CPython 3.14 documents an
  `-X importtime=2` mode for reporting already-loaded modules, but real CPython
  3.14 output is **unverified here**. Under `--format auto`, any trace with
  `cached | cached` rows is routed to the strict synthetic `cpy314-post/1`
  grammar.

## Use

Requires already provisioned Rust and Cargo **1.85.0** (MSRV) or newer on
`x86_64-unknown-linux-gnu`. Rust standard library only (zero external crates in
`Cargo.lock`, `publish = false`, `#![forbid(unsafe_code)]`).

```sh
cargo build --offline --locked --bin py-import-xray
./target/debug/py-import-xray --help
./target/debug/py-import-xray --version
./target/debug/py-import-xray help
./target/debug/py-import-xray report < tests/data/a.trace
./target/debug/py-import-xray report --json < tests/data/b.trace
./target/debug/py-import-xray report --format cpy3-importtime < tests/data/cpy312_sysconfig.trace
./target/debug/py-import-xray diff --json tests/data/a.trace tests/data/b.trace
./target/debug/py-import-xray analyze --json < tests/data/b.trace
./target/debug/py-import-xray check --max-total-us 500 < tests/data/a.trace
./target/debug/py-import-xray export --to sarif < tests/data/b.trace
./target/debug/py-import-xray export --to flamegraph-folded < tests/data/a.trace
./target/debug/py-import-xray export --to svg --title "Sample b.trace import icicle" < tests/data/b.trace
```

## File-Operand Contract and Non-Goals

- `report`, `analyze`, `export --to flamegraph-folded`, and `export --to svg`
  read standard input only.
- `diff <base> <cand>`, paired `check --base <p> --cand <p>`, and paired
  `export --to sarif --base <p> --cand <p>` open **only caller-supplied regular
  files** (or `-` for stdin on at most one operand). Caller-named symlinks are
  followed only when their resolved target is a regular file; pre-open
  `fs::metadata` and post-open `(dev, ino)` verification reject FIFOs,
  character/block devices, Unix sockets, and directories cleanly with `E_READ`
  (exit `5`) without blocking, and all reads are bounded by
  `take(max_bytes + 1)`.
- **Trace-only boundary**: No subcommand executes Python, parses Python source
  or ASTs, resolves module names on disk, derives filesystem paths from trace
  content, saves files, emits lazy-import refactor suggestions, or uses a
  network. Import cycles are invisible in level-1 completion forests and are
  not claimed as detected. **Reports contain the supplied module names.** Keep
  traces and reports private.

## Subcommands

- `--help`: Exact frozen v0.1 one-line usage (exit `0`, never reads stdin).
- `-h` / `help [report|diff|analyze|check|export]` / `<subcommand> --help`:
  Detailed v0.2 usage and caveats (exit `0`, never reads stdin).
- `--version`: Prints `py-import-xray 0.2.0` (exit `0`, never reads stdin).
- `report [--json] [--format <cpy314-post|cpy3-importtime|auto>] [LIMIT_FLAGS]`:
  Emits `py-import-xray/1` text or compact JSON. `cpy314-post/1` output is
  byte-for-byte identical to v0.1; `cpy3-importtime/1` appends
  `noise_lines_skipped`.
- `diff [--json] [--format <fmt>] [--min-delta-us <N>] [LIMIT_FLAGS] <base> <cand>`:
  Emits `py-import-xray-diff/1` with per-module `delta_self_us` and
  `delta_max_inclusive_us`, streamed `new_transitive_imports` parent chains,
  `new_root_imports`, `removed_imports`, `depth_shifts`, and skipped-noise
  counts.
- `analyze [--json] [--format <fmt>] [--top <N>] [LIMIT_FLAGS]`:
  Emits `py-import-xray-analyze/1` with `heaviest_chain`
  (`basis: "max_inclusive_descent"`, unclamped `u64` `share_bps` computed via
  `u128`), top-level `packages` rollups partitioning `self_sum_us` exactly, and
  deterministic `anomalies` (`duplicate_timed_import`, `reimport_after_cache`
  excluding circular-import descendants, `accounting_violation` on
  `cpy3-importtime/1` when `gap_us > 0 || gap_us < -n_timed_children`,
  `unattributed_gap` on `cpy314-post/1` when `|gap_us| >= 100`, and
  `excessive_depth` at depth `>= 16`). `critical_path` remains reserved and
  unknown (`unknown` / `null`) in every output: single-threaded imports execute
  sequentially, so every timed import contributes to wall time, not only
  `heaviest_chain`.
- `check [--json] [--format <fmt>] [--base <p> --cand <p>] [--max-total-us <N>] [--max-regression-us <N>] [--max-module-self-us <N>] [--fail-on-duplicate] [LIMIT_FLAGS]`:
  Deterministic CI budget gate (`py-import-xray-check/1`). Exits `0` on `PASS`
  and `1` on `FAIL` (structured stdout verdict, empty stderr).
- `export --to <sarif|flamegraph-folded|svg> [--format <fmt>] [EXPORT_FLAGS] [LIMIT_FLAGS]`:
  - `sarif`: OASIS SARIF 2.1.0 JSON (`XRAY001..XRAY007`). Emits
    `logicalLocations` by default; optional `--artifact-uri <relpath>`
    (restricted to `[A-Za-z0-9._~/-]`, no leading/trailing `/`, no `..`) adds
    `physicalLocation`. Supports paired `--base`/`--cand` + `--max-regression-us`.
  - `flamegraph-folded`: Brendan Gregg folded stacks (`--min-us <N>`, default
    `1`) with a cumulative key-byte budget capped by `max_output_bytes`.
  - `svg`: Pure-ASCII (`0x20..=0x7e` + LF), XML-escaped icicle chart
    (`--title`, `--width 320..=4096`, `--min-us`). Uses iterative bottom-up
    `subtree_self_sum_us` and `u128` coordinate scaling (with zero-total guard)
    so boxes never overlap even on negative-gap or zero-duration traces.

## Accounting and Attribution Caveats

- `gap_us` is `inclusive_us - self_us - sum(direct_timed_child.inclusive_us)`.
  Never sum `inclusive_us` across nesting levels.
- `self_sum_us` counts each measured self time once; `root_inclusive_sum_us`
  sums measured roots only. Do not add the two.
- **CPython `-X importtime` caveats**:
  - Failed imports still emit timed rows (so `duplicate_timed_import` often
    indicates retried failed imports or interleaved streams).
  - Dynamic `importlib.import_module(...)` calls omit the parent module row.
  - Forked child processes inherit and write into the parent stderr stream.
  - Multi-threaded imports and `importlib.util.LazyLoader` can reorder or defer
    execution outside the recorded row.
  - `coverage` is always `unknown`; `process_us` and `critical_path` are always
    unknown (`null`). **These observations cannot establish cause, wall time,
    or savings.**

## Streaming Resource Limits and Exit Codes

All tree traversals are iterative (explicit stacks, zero recursion over tree
depth), and all timing tokens are capped at 12 canonical decimal digits
(`<= 999,999,999,999`, guaranteeing overflow-free `i64` sums and `u128` ratios).

| Flag | `cpy314-post` Default & Hard Max | `cpy3-importtime` / `auto` Default | Compile-Time Hard Ceiling | Error |
| --- | ---: | ---: | ---: | --- |
| `--max-bytes` | `262,144` | `16,777,216` | `134,217,728` | `E_BYTES` (`4`) |
| `--max-nodes` | `2,048` | `65,536` | `500,000` | `E_ROWS` (`4`) |
| `--max-line-bytes` | `512` | `4,096` | `65,536` | `E_LINE` (`4`) |
| `--max-depth` | `32` | `256` | `10,240` | `E_DEPTH` (`4`) |
| *(name bytes)* | `128` | `256` | `256` | `E_NAME_SIZE` (`4`) |
| `--max-output-bytes` | `2,097,152` | `33,554,432` | `134,217,728` | `E_OUTPUT` (`4`) |

Under `cpy314-post` (including default `report`), limit flags may only tighten
bounds below the v0.1 defaults; values above the v0.1 defaults exit `2`
(`E_USAGE`). Under `134,217,728` bytes, `max_depth = 10,240` is strictly
reachable (~`100.23 MiB` for a minimal depth-`10,240` chain).

- **`0`**: Success (`check` passed).
- **`1`**: `check` budget gate failed (structured verdict on stdout, empty stderr).
- **`2`**: `E_USAGE` (invalid/duplicate flags, invalid combinations, or out-of-range limits; never reads stdin).
- **`3`**: Format/data error (`E_HEADER`, `E_EMPTY`, `E_TRUNCATED`, `E_BYTE`, `E_ROW`, `E_ORDER`, `E_INDENT`, `E_NAME`, `E_ORPHAN`, `E_CACHE_PARENT`).
- **`4`**: Resource/limit error (`E_BYTES`, `E_ROWS`, `E_LINE`, `E_NUMBER`, `E_DEPTH`, `E_NAME_SIZE`, `E_OUTPUT`).
- **`5`**: I/O or internal invariant error (`E_READ`, `E_WRITE`, `E_INTERNAL`).

## Offline Verification and Security Checks

```sh
./scripts/verify.sh
./scripts/verify.sh --bench
./scripts/verify.sh --live-python
./scripts/security.sh
```

`scripts/verify.sh` runs offline (`CARGO_NET_OFFLINE=true`) using an out-of-tree
`CARGO_TARGET_DIR`, verifying `cargo fmt --check`, `cargo clippy --all-targets
-- -D warnings`, all unit/integration/hygiene/adversarial test suites, and
debug + release CLI replays (including byte-for-byte replay of
`docs/plates/sample-icicle.svg`). `--bench` runs `examples/bench.rs` in release
mode; `--live-python` runs an opt-in offline `python3 -I -B -S -X importtime`
round-trip. `scripts/security.sh` fails closed on pinned offline `gitleaks`,
zero-dependency and `#![forbid(unsafe_code)]` invariants across `src/` and
`examples/`, and pinned offline `cargo-audit`.

## License

MIT License. See [LICENSE](LICENSE).
