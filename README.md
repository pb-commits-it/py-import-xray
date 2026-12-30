# py-import-xray

Read one finite stream of **synthetic import completions** from standard input.
The text report shows where each observation sits in a tree and which names
have the largest recorded self sums. JSON keeps the observations in input
order and gives each one an explicit parent ID.

`cpy314-post/1` names the grammar below, **not** a producer or a compatibility
claim. Real CPython 3.14.0 trace formatting, cache spelling and placement,
and loader behavior are **unverified**. In particular, `cached` in both
columns is hypothetical until actually witnessed. A sample with no such
row would not confirm it. Matching input does not establish version,
completeness, serial execution or successful imports.

## Use

The reference environment requires already provisioned Rust and Cargo
1.85.0 on `x86_64-unknown-linux-gnu`. Rust standard library only. From this
directory, using Cargo's default target directory:

```sh
cargo build --offline --locked --bin py-import-xray
./target/debug/py-import-xray --help
./target/debug/py-import-xray report < tests/data/a.trace
./target/debug/py-import-xray report --json < tests/data/b.trace
cargo test --offline --locked --test cli
```

These are the only three argument forms. `--help` and invalid arguments
never read stdin. The reader does not run Python or a target command, open
file operands, resolve module names, save results or use a network. **Reports
contain the supplied names.** Keep traces and reports private. Send EOF;
the caller controls stalled pipes and cancellation. Do not rely on reusing
the stream after a report: standard I/O can read ahead.

## Reading a report

For example, this is a complete synthetic input (each line ends in LF):

```text
import time: self [us] | cumulative | imported package
import time: 3 | 3 |   library
import time: cached | cached |   library
import time: 2 | 6 | app
```

The root `app` reports 2 microseconds of self time and 6 inclusive. Its two
children are distinct observations: one measured 3, the other reported no
duration. Its **gap** is 6 − 2 − 3 = 1 microsecond. The self sum is 5 and
the root sum is 6. Don't insert an extra node or charge a cache hit to
make these agree.

- IDs are physical line numbers minus one, including cache rows. The text
  tree is parent-first with two extra spaces per level, roots and siblings
  in increasing ID order. Compact JSON (`py-import-xray/1`) lists `events`
  by ID, with `parent: null` on roots. Both reports end in LF.
- `gap_us` is inclusive minus self minus the inclusives of **direct timed
  children only**. It can be negative. `gap_rows` counts both signs even
  when they cancel. In text, `-` alone means absent; `-120` is a number.
  In JSON, absent durations are `null`, distinct from a measured zero.
- `self_sum_us` counts each measured self once. `root_inclusive_sum_us`
  counts only measured roots. These are alternatives: never add the two.
  Both are absent without timed observations. No report total combines
  inclusive values across nesting levels. **Do not sum `events[].inclusive_us`.**
- `names` groups exact case-sensitive labels, counts timed and cached rows
  separately and sums only timed self. Numeric sums sort descending before
  absent sums, with ASCII name order breaking ties. This is a sort key,
  not a causal ranking. Dots and repeated names imply no edges.

In [A](tests/data/a.txt) and [B](tests/data/b.txt) the self sum and root
sum agree: 340 in A, 9,340 in B. Only observation 4 (`_accel`) changes self,
by 9,000. Its parents' inclusives change too, **not** their self times.
The incorrect totals 775 and 27,775 would count that change three times.
Each invocation reads one stream; the comparison here is by hand.

Rounding, missing work or grouping can leave discrepancies. Even perfect
agreement can hide a missing root, a splice or interleaved streams. The
reader has no timeline, process boundary, file or loader information.
`coverage` is always `unknown`; `process_us` and `critical_path` are unknown
(JSON `null`). These observations cannot establish cause, wall time or savings.

## Exact input subset

Use the literal first line above, then at least one row. Only printable
ASCII (0x20–0x7e) before each LF. No tabs, CR, blank lines, repeated header,
logging, BOM or other text. Non-ASCII identifiers reject the **whole**
stream with `E_BYTE`, even if valid in Python.

1. Start a row with `import time:` and one or more spaces. Write a token,
   one space, `|`, one or more spaces, a second token, one space, `|`,
   **one mandatory space**, indentation, and the name. No trailing padding.
2. Tokens are either both `cached` or both canonical unsigned decimal
   integers in microseconds, self then inclusive. Only zero itself may
   start with zero. Self cannot exceed inclusive. At most 12 digits each.
3. Each **two** indentation spaces add one depth (0–32). A name is 1–128
   bytes of dot-separated `[A-Za-z_][A-Za-z0-9_]*` components.
4. Complete children before their parent. A non-root needs an enclosing
   completion exactly one level shallower; a cache row can only be a leaf.
   Starting a new subtree can increase depth by more than one.

## Errors and bounds

Success exits 0 with empty stderr. Errors print `error CODE line=N` and LF
on stderr. The header is line 1; global errors use 0. Neither report mode
emits a prefix on validation failure. Nothing is skipped or repaired.

- **2**: `E_USAGE` for any other argument vector.
- **3**: `E_HEADER` (including empty input), `E_EMPTY` (header only, line 2),
  `E_TRUNCATED` (missing LF), `E_BYTE`, `E_ROW` (layout or token syntax),
  `E_ORDER`, `E_INDENT`, `E_NAME`, `E_ORPHAN`, `E_CACHE_PARENT`.
- **4**: `E_BYTES` (262,144 bytes including LFs; stop at the first excess
  byte), `E_ROWS` (2,048 data rows), `E_LINE` (512 bytes excluding LF),
  `E_NUMBER`, `E_DEPTH`, `E_NAME_SIZE`, or the defensive `E_OUTPUT`
  staging cap (2,097,152 bytes).
- **5**: reported input errors `E_READ`, stdout write or flush errors
  `E_WRITE`, or a failed internal invariant `E_INTERNAL`. A failed sink
  may already have received a prefix. Diagnostics are best effort.

The stream byte limit comes first. Then take the first lexical failure in
file order. Check row count, length, LF and printable bytes **even on line
1 before header equality**. Check both token forms before either magnitude,
then time order, indentation, depth, name size and spelling. Only afterward
check structure **in reverse order**, reporting the first offending child's
line encountered that way. For two depth-1 rows on lines 2 and 3 with no
root, this means `E_ORPHAN` on line 3.

Supply functioning standard descriptors. Closing one before launch is a
caller error outside the I/O guarantee: the runtime may sanitize it before
the reader runs. On the reference Linux build, closed stdin looks like EOF
(`E_HEADER` line 1), closed stdout can silently discard a valid report
(exit 0), and closed stderr can lose a diagnostic without changing status.
The Linux integration tests use actual closures via `/bin/bash`, a directory
as input and `/dev/full` as output. Only the test harness sets these up.

## License

MIT License. See [LICENSE](LICENSE).
