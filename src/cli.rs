use crate::analyze;
use crate::check::{self, CheckConfig};
use crate::diff;
use crate::export::{self, SarifOptions, SvgOptions};
use crate::limits::{LimitOverrides, Limits};
use crate::report;
use crate::trace::{self, FormatArg, Trace};
use crate::{Error, Result};
use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Take, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const FROZEN_USAGE: &str = "usage: py-import-xray report [--json] < trace\n";

const GENERAL_HELP: &str = "\
py-import-xray: offline Python import-time trace analyzer

Usage:
  py-import-xray --help
  py-import-xray --version
  py-import-xray -h | help [report|diff|analyze|check|export]
  py-import-xray report [--json] [--format <cpy314-post|cpy3-importtime|auto>] [LIMIT_FLAGS] < trace
  py-import-xray diff [--json] [--format <fmt>] [--min-delta-us <N>] [LIMIT_FLAGS] <base> <cand>
  py-import-xray analyze [--json] [--format <fmt>] [--top <N>] [LIMIT_FLAGS] < trace
  py-import-xray check [--json] [--format <fmt>] [--base <p> --cand <p>] [BUDGET_FLAGS] [LIMIT_FLAGS]
  py-import-xray export --to <sarif|flamegraph-folded|svg> [--format <fmt>] [EXPORT_FLAGS] [LIMIT_FLAGS]

Limit flags (strictly positive integers):
  --max-bytes <N>         Maximum input stream bytes (ceiling 134217728)
  --max-line-bytes <N>    Maximum input line bytes (ceiling 65536)
  --max-depth <N>         Maximum import nesting depth (ceiling 10240)
  --max-nodes <N>         Maximum trace rows (ceiling 500000)
  --max-output-bytes <N>  Maximum rendered output bytes (ceiling 134217728)
  Under cpy314-post (including default report), limit flags may only tighten
  bounds below the v0.1 defaults; values above v0.1 defaults exit 2 (E_USAGE).

Dialects:
  cpy314-post      Synthetic v0.1 grammar (default for report; real CPython 3.14.0
                   formatting and cache spelling are unverified)
  cpy3-importtime  Grammar observed on CPython 3.12.3 -X importtime (level 1) on
                   x86_64 Linux; skips clean UTF-8 stderr noise lines, fails closed
                   on glued 'import time:' substrings
  auto             Routes traces containing cached rows strictly to cpy314-post/1
                   (enforcing all v0.1 bounds), otherwise cpy3-importtime/1

File operands:
  diff and paired check/export open only caller-supplied regular files (following
  caller-named symlinks to regular files only; pre-open metadata + post-open
  (dev, ino) checks reject FIFOs, devices, sockets, and directories without
  blocking). Trace contents never produce filesystem paths.

Attribution caveats:
  Failed imports emit timed rows; dynamic importlib.import_module calls omit the
  parent row; forked children share stderr; multi-threaded runs and LazyLoader can
  skew attribution. Observations cannot establish cause, wall time, or savings.
";

const REPORT_HELP: &str = "\
Usage:
  py-import-xray report [--json] [--format <cpy314-post|cpy3-importtime|auto>] [LIMIT_FLAGS] < trace

Reads one finite trace stream from standard input and emits either a text tree
and name-sum table or compact JSON (schema py-import-xray/1).

Flags:
  --json                  Emit compact single-line JSON instead of text
  --format <fmt>          Input dialect: cpy314-post (default), cpy3-importtime, or auto
  --max-bytes <N>         Stream byte limit (tighten-only under cpy314-post)
  --max-line-bytes <N>    Line byte limit (tighten-only under cpy314-post)
  --max-depth <N>         Nesting depth limit (tighten-only under cpy314-post)
  --max-nodes <N>         Row count limit (tighten-only under cpy314-post)
  --max-output-bytes <N>  Output byte limit (tighten-only under cpy314-post)
  --help, -h              Show this help text without reading stdin

Caveats:
  critical_path remains unknown in report output. Failed imports, dynamic
  importlib.import_module calls, forked children sharing stderr, multi-threaded
  execution, and LazyLoader can affect recorded rows.
  Observations cannot establish cause, wall time, or savings.
";

const DIFF_HELP: &str = "\
Usage:
  py-import-xray diff [--json] [--format <auto|cpy3-importtime|cpy314-post>] [--min-delta-us <N>] [LIMIT_FLAGS] <base> <cand>

Compares two import traces (base vs candidate) and reports self/max-inclusive
deltas, new transitive imports with parent chains, new roots, removed imports,
and depth shifts (schema py-import-xray-diff/1).

Flags:
  --json                  Emit compact single-line JSON instead of text
  --format <fmt>          Input dialect: auto (default), cpy3-importtime, or cpy314-post
  --min-delta-us <N>      Filter module rows to |delta_self| >= N or |delta_max_inclusive| >= N (default 0)
  --max-bytes <N>         Stream byte limit
  --max-line-bytes <N>    Line byte limit
  --max-depth <N>         Nesting depth limit
  --max-nodes <N>         Row count limit
  --max-output-bytes <N>  Output byte limit
  --help, -h              Show this help text without reading stdin

Operands:
  <base> <cand>           Regular file paths (or '-' for stdin on at most one operand).
                          Non-regular files (FIFOs, devices, sockets, directories) fail
                          closed with E_READ (exit 5) without blocking.

Caveats:
  Observations cannot establish cause, wall time, or savings.
";

const ANALYZE_HELP: &str = "\
Usage:
  py-import-xray analyze [--json] [--format <auto|cpy3-importtime|cpy314-post>] [--top <N>] [LIMIT_FLAGS] < trace

Extracts the heaviest inclusive descent chain (heaviest_chain), top-level package
self-time rollups, and import anomaly diagnostics (schema py-import-xray-analyze/1).

Flags:
  --json                  Emit compact single-line JSON instead of text
  --format <fmt>          Input dialect: auto (default), cpy3-importtime, or cpy314-post
  --top <N>               Limit package rollup table to top N packages (N >= 1)
  --max-bytes <N>         Stream byte limit
  --max-line-bytes <N>    Line byte limit
  --max-depth <N>         Nesting depth limit
  --max-nodes <N>         Row count limit
  --max-output-bytes <N>  Output byte limit
  --help, -h              Show this help text without reading stdin

Caveats:
  critical_path remains unknown in all outputs. Single-threaded imports execute
  sequentially, so every timed import contributes to wall time, not only
  heaviest_chain. Failed imports emit timed rows (so duplicate_timed_import often
  indicates retried failures or interleaved streams); importlib.import_module omits
  the parent row; forked children share stderr; multi-threaded execution and
  LazyLoader can skew attribution.
  Observations cannot establish cause, wall time, or savings.
";

const CHECK_HELP: &str = "\
Usage:
  py-import-xray check [--json] [--format <fmt>] [--max-total-us <N>] [--max-module-self-us <N>] [--fail-on-duplicate] [LIMIT_FLAGS] < trace
  py-import-xray check [--json] [--format <fmt>] --base <path> --cand <path> [--max-total-us <N>] [--max-regression-us <N>] [--max-module-self-us <N>] [--fail-on-duplicate] [LIMIT_FLAGS]

Evaluates deterministic import-time budget rules (schema py-import-xray-check/1).
Exits 0 when all budgets pass, 1 when any budget fails (with empty stderr), and
2/3/4/5 on usage, format, limit, or I/O errors.

Flags:
  --json                    Emit compact single-line JSON verdict
  --format <fmt>            Input dialect: auto (default), cpy3-importtime, or cpy314-post
  --base <path|->           Baseline trace file for paired mode (requires --cand)
  --cand <path|->           Candidate trace file for paired mode (requires --base)
  --max-total-us <N>        Fail if observed total exceeds N us
  --max-regression-us <N>   Fail if cand_total - base_total exceeds N us (paired only)
  --max-module-self-us <N>  Fail if any module's summed self time exceeds N us
  --fail-on-duplicate       Fail if any module has duplicate timed imports
  --max-bytes <N>           Stream byte limit
  --max-line-bytes <N>      Line byte limit
  --max-depth <N>           Nesting depth limit
  --max-nodes <N>           Row count limit
  --max-output-bytes <N>    Output byte limit
  --help, -h                Show this help text without reading stdin

Caveats:
  Observations cannot establish cause, wall time, or savings.
";

const EXPORT_HELP: &str = "\
Usage:
  py-import-xray export --to sarif [--format <fmt>] [--artifact-uri <relpath>] [--max-total-us <N>] [--max-module-self-us <N>] [--base <p> --cand <p> [--max-regression-us <N>]] [LIMIT_FLAGS]
  py-import-xray export --to flamegraph-folded [--format <fmt>] [--min-us <N>] [LIMIT_FLAGS] < trace
  py-import-xray export --to svg [--format <fmt>] [--title <text>] [--width <px>] [--min-us <N>] [LIMIT_FLAGS] < trace

Exports a trace as OASIS SARIF 2.1.0 JSON, Brendan Gregg folded stacks, or a
pure-ASCII SVG icicle chart.

Flags:
  --to <target>             Export format: sarif, flamegraph-folded, or svg (required)
  --format <fmt>            Input dialect: auto (default), cpy3-importtime, or cpy314-post
  --artifact-uri <relpath>  Relative path [A-Za-z0-9._~/-] (no leading '/', no '..') for SARIF physicalLocation
  --max-total-us <N>        Emit SARIF XRAY005 when total exceeds N us (sarif only)
  --max-module-self-us <N>  Emit SARIF XRAY006 when module self sum exceeds N us (sarif only)
  --base <p> --cand <p>     Paired SARIF mode (does not read stdin unless '-' is passed)
  --max-regression-us <N>   Emit SARIF XRAY007 when cand - base exceeds N us (paired sarif only)
  --min-us <N>              Minimum duration threshold in us (default 1; folded/svg only)
  --title <text>            Printable ASCII title (1..=120 bytes; svg only)
  --width <px>              SVG width in pixels (320..=4096, default 1200; svg only)
  --max-bytes <N>           Stream byte limit
  --max-line-bytes <N>      Line byte limit
  --max-depth <N>           Nesting depth limit
  --max-nodes <N>           Row count limit
  --max-output-bytes <N>    Output byte limit
  --help, -h                Show this help text without reading stdin

Caveats:
  Observations cannot establish cause, wall time, or savings.
";

#[derive(Debug, Clone)]
pub(crate) enum Operand {
    Stdin,
    File(PathBuf),
}

impl Operand {
    fn from_os(raw: &OsString) -> Self {
        if raw == "-" {
            Self::Stdin
        } else {
            Self::File(PathBuf::from(raw))
        }
    }
}

enum ExportAction {
    Sarif {
        format: FormatArg,
        limits: Limits,
        pair: Option<(Operand, Operand)>,
        opts: SarifOptions,
    },
    Folded {
        format: FormatArg,
        limits: Limits,
        min_us: i64,
    },
    Svg {
        format: FormatArg,
        limits: Limits,
        opts: SvgOptions,
    },
}

enum Action {
    Print(String),
    Report {
        json: bool,
        format: FormatArg,
        limits: Limits,
    },
    Diff {
        json: bool,
        format: FormatArg,
        limits: Limits,
        min_delta_us: i64,
        base: Operand,
        cand: Operand,
    },
    Analyze {
        json: bool,
        format: FormatArg,
        limits: Limits,
        top: Option<usize>,
    },
    Check {
        json: bool,
        format: FormatArg,
        limits: Limits,
        pair: Option<(Operand, Operand)>,
        config: CheckConfig,
    },
    Export(ExportAction),
}

struct RunOutput {
    exit_code: u8,
    stdout: String,
}

fn parse_nonneg_i64(s: &str) -> Result<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::global(2, "E_USAGE"));
    }
    s.parse::<i64>().map_err(|_| Error::global(2, "E_USAGE"))
}

fn parse_pos_usize(s: &str) -> Result<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::global(2, "E_USAGE"));
    }
    let val = s
        .parse::<usize>()
        .map_err(|_| Error::global(2, "E_USAGE"))?;
    if val == 0 {
        return Err(Error::global(2, "E_USAGE"));
    }
    Ok(val)
}

fn parse_svg_width(s: &str) -> Result<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::global(2, "E_USAGE"));
    }
    let val = s.parse::<u32>().map_err(|_| Error::global(2, "E_USAGE"))?;
    if !(320..=4096).contains(&val) {
        return Err(Error::global(2, "E_USAGE"));
    }
    Ok(val)
}

fn try_parse_limit_flag(
    flag: &str,
    rest: &[OsString],
    i: usize,
    overrides: &mut LimitOverrides,
) -> Result<bool> {
    let slot = match flag {
        "--max-bytes" => &mut overrides.max_bytes,
        "--max-line-bytes" => &mut overrides.max_line_bytes,
        "--max-depth" => &mut overrides.max_depth,
        "--max-nodes" => &mut overrides.max_nodes,
        "--max-output-bytes" => &mut overrides.max_output_bytes,
        _ => return Ok(false),
    };
    if slot.is_some() || i + 1 >= rest.len() {
        return Err(Error::global(2, "E_USAGE"));
    }
    let val = rest[i + 1]
        .to_str()
        .ok_or_else(|| Error::global(2, "E_USAGE"))?;
    *slot = Some(parse_pos_usize(val)?);
    Ok(true)
}

fn parse_args(raw_args: Vec<OsString>) -> Result<Action> {
    if raw_args.is_empty() {
        return Err(Error::global(2, "E_USAGE"));
    }
    let first = raw_args[0]
        .to_str()
        .ok_or_else(|| Error::global(2, "E_USAGE"))?;
    match first {
        "--help" => {
            if raw_args.len() == 1 {
                Ok(Action::Print(FROZEN_USAGE.to_owned()))
            } else {
                Err(Error::global(2, "E_USAGE"))
            }
        }
        "--version" => {
            if raw_args.len() == 1 {
                Ok(Action::Print(
                    concat!("py-import-xray ", env!("CARGO_PKG_VERSION"), "\n").to_owned(),
                ))
            } else {
                Err(Error::global(2, "E_USAGE"))
            }
        }
        "-h" => {
            if raw_args.len() == 1 {
                Ok(Action::Print(GENERAL_HELP.to_owned()))
            } else {
                Err(Error::global(2, "E_USAGE"))
            }
        }
        "help" => {
            if raw_args.len() == 1 {
                return Ok(Action::Print(GENERAL_HELP.to_owned()));
            }
            if raw_args.len() == 2 {
                let topic = raw_args[1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                return match topic {
                    "report" => Ok(Action::Print(REPORT_HELP.to_owned())),
                    "diff" => Ok(Action::Print(DIFF_HELP.to_owned())),
                    "analyze" => Ok(Action::Print(ANALYZE_HELP.to_owned())),
                    "check" => Ok(Action::Print(CHECK_HELP.to_owned())),
                    "export" => Ok(Action::Print(EXPORT_HELP.to_owned())),
                    _ => Err(Error::global(2, "E_USAGE")),
                };
            }
            Err(Error::global(2, "E_USAGE"))
        }
        "report" => parse_report_flags(&raw_args[1..]),
        "diff" => parse_diff_flags(&raw_args[1..]),
        "analyze" => parse_analyze_flags(&raw_args[1..]),
        "check" => parse_check_flags(&raw_args[1..]),
        "export" => parse_export_flags(&raw_args[1..]),
        _ => Err(Error::global(2, "E_USAGE")),
    }
}

fn parse_report_flags(rest: &[OsString]) -> Result<Action> {
    if rest.len() == 1 && (rest[0] == "--help" || rest[0] == "-h") {
        return Ok(Action::Print(REPORT_HELP.to_owned()));
    }
    let mut json = false;
    let mut format: Option<FormatArg> = None;
    let mut overrides = LimitOverrides::default();
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i]
            .to_str()
            .ok_or_else(|| Error::global(2, "E_USAGE"))?;
        if try_parse_limit_flag(arg, rest, i, &mut overrides)? {
            i += 2;
            continue;
        }
        match arg {
            "--json" => {
                if json {
                    return Err(Error::global(2, "E_USAGE"));
                }
                json = true;
                i += 1;
            }
            "--format" => {
                if format.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                let parsed =
                    FormatArg::parse_flag(val).ok_or_else(|| Error::global(2, "E_USAGE"))?;
                format = Some(parsed);
                i += 2;
            }
            _ => return Err(Error::global(2, "E_USAGE")),
        }
    }
    let format = format.unwrap_or(FormatArg::Cpy314Post);
    let limits = overrides.resolve(format)?;
    Ok(Action::Report {
        json,
        format,
        limits,
    })
}

fn parse_diff_flags(rest: &[OsString]) -> Result<Action> {
    if rest.len() == 1 && (rest[0] == "--help" || rest[0] == "-h") {
        return Ok(Action::Print(DIFF_HELP.to_owned()));
    }
    let mut json = false;
    let mut format: Option<FormatArg> = None;
    let mut min_delta_us: Option<i64> = None;
    let mut overrides = LimitOverrides::default();
    let mut operands: Vec<Operand> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let raw = &rest[i];
        if let Some(s) = raw.to_str() {
            if try_parse_limit_flag(s, rest, i, &mut overrides)? {
                i += 2;
                continue;
            }
            match s {
                "--json" => {
                    if json {
                        return Err(Error::global(2, "E_USAGE"));
                    }
                    json = true;
                    i += 1;
                    continue;
                }
                "--format" => {
                    if format.is_some() || i + 1 >= rest.len() {
                        return Err(Error::global(2, "E_USAGE"));
                    }
                    let val = rest[i + 1]
                        .to_str()
                        .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                    let parsed =
                        FormatArg::parse_flag(val).ok_or_else(|| Error::global(2, "E_USAGE"))?;
                    format = Some(parsed);
                    i += 2;
                    continue;
                }
                "--min-delta-us" => {
                    if min_delta_us.is_some() || i + 1 >= rest.len() {
                        return Err(Error::global(2, "E_USAGE"));
                    }
                    let val = rest[i + 1]
                        .to_str()
                        .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                    min_delta_us = Some(parse_nonneg_i64(val)?);
                    i += 2;
                    continue;
                }
                "-" => {
                    operands.push(Operand::Stdin);
                    i += 1;
                    continue;
                }
                flag if flag.starts_with('-') => {
                    return Err(Error::global(2, "E_USAGE"));
                }
                _ => {}
            }
        }
        operands.push(Operand::File(PathBuf::from(raw)));
        i += 1;
    }

    if operands.len() != 2 {
        return Err(Error::global(2, "E_USAGE"));
    }
    let cand = operands.pop().ok_or(Error::INTERNAL)?;
    let base = operands.pop().ok_or(Error::INTERNAL)?;
    if matches!((&base, &cand), (Operand::Stdin, Operand::Stdin)) {
        return Err(Error::global(2, "E_USAGE"));
    }
    let format = format.unwrap_or(FormatArg::Auto);
    let limits = overrides.resolve(format)?;
    Ok(Action::Diff {
        json,
        format,
        limits,
        min_delta_us: min_delta_us.unwrap_or(0),
        base,
        cand,
    })
}

fn parse_analyze_flags(rest: &[OsString]) -> Result<Action> {
    if rest.len() == 1 && (rest[0] == "--help" || rest[0] == "-h") {
        return Ok(Action::Print(ANALYZE_HELP.to_owned()));
    }
    let mut json = false;
    let mut format: Option<FormatArg> = None;
    let mut top: Option<usize> = None;
    let mut overrides = LimitOverrides::default();
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i]
            .to_str()
            .ok_or_else(|| Error::global(2, "E_USAGE"))?;
        if try_parse_limit_flag(arg, rest, i, &mut overrides)? {
            i += 2;
            continue;
        }
        match arg {
            "--json" => {
                if json {
                    return Err(Error::global(2, "E_USAGE"));
                }
                json = true;
                i += 1;
            }
            "--format" => {
                if format.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                let parsed =
                    FormatArg::parse_flag(val).ok_or_else(|| Error::global(2, "E_USAGE"))?;
                format = Some(parsed);
                i += 2;
            }
            "--top" => {
                if top.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                top = Some(parse_pos_usize(val)?);
                i += 2;
            }
            _ => return Err(Error::global(2, "E_USAGE")),
        }
    }
    let format = format.unwrap_or(FormatArg::Auto);
    let limits = overrides.resolve(format)?;
    Ok(Action::Analyze {
        json,
        format,
        limits,
        top,
    })
}

fn validate_pair(
    base: Option<Operand>,
    cand: Option<Operand>,
) -> Result<Option<(Operand, Operand)>> {
    match (base, cand) {
        (None, None) => Ok(None),
        (Some(b), Some(c)) => {
            if matches!((&b, &c), (Operand::Stdin, Operand::Stdin)) {
                return Err(Error::global(2, "E_USAGE"));
            }
            Ok(Some((b, c)))
        }
        _ => Err(Error::global(2, "E_USAGE")),
    }
}

fn parse_check_flags(rest: &[OsString]) -> Result<Action> {
    if rest.len() == 1 && (rest[0] == "--help" || rest[0] == "-h") {
        return Ok(Action::Print(CHECK_HELP.to_owned()));
    }
    let mut json = false;
    let mut format: Option<FormatArg> = None;
    let mut base: Option<Operand> = None;
    let mut cand: Option<Operand> = None;
    let mut config = CheckConfig::default();
    let mut overrides = LimitOverrides::default();

    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i]
            .to_str()
            .ok_or_else(|| Error::global(2, "E_USAGE"))?;
        if try_parse_limit_flag(arg, rest, i, &mut overrides)? {
            i += 2;
            continue;
        }
        match arg {
            "--json" => {
                if json {
                    return Err(Error::global(2, "E_USAGE"));
                }
                json = true;
                i += 1;
            }
            "--format" => {
                if format.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                format =
                    Some(FormatArg::parse_flag(val).ok_or_else(|| Error::global(2, "E_USAGE"))?);
                i += 2;
            }
            "--base" => {
                if base.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                base = Some(Operand::from_os(&rest[i + 1]));
                i += 2;
            }
            "--cand" => {
                if cand.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                cand = Some(Operand::from_os(&rest[i + 1]));
                i += 2;
            }
            "--max-total-us" => {
                if config.max_total_us.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                config.max_total_us = Some(parse_nonneg_i64(val)?);
                i += 2;
            }
            "--max-regression-us" => {
                if config.max_regression_us.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                config.max_regression_us = Some(parse_nonneg_i64(val)?);
                i += 2;
            }
            "--max-module-self-us" => {
                if config.max_module_self_us.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                config.max_module_self_us = Some(parse_nonneg_i64(val)?);
                i += 2;
            }
            "--fail-on-duplicate" => {
                if config.fail_on_duplicate {
                    return Err(Error::global(2, "E_USAGE"));
                }
                config.fail_on_duplicate = true;
                i += 1;
            }
            _ => return Err(Error::global(2, "E_USAGE")),
        }
    }

    let pair = validate_pair(base, cand)?;
    if !config.has_any_rule() {
        return Err(Error::global(2, "E_USAGE"));
    }
    if config.max_regression_us.is_some() && pair.is_none() {
        return Err(Error::global(2, "E_USAGE"));
    }
    let format = format.unwrap_or(FormatArg::Auto);
    let limits = overrides.resolve(format)?;

    Ok(Action::Check {
        json,
        format,
        limits,
        pair,
        config,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExportTarget {
    Sarif,
    Folded,
    Svg,
}

fn parse_export_flags(rest: &[OsString]) -> Result<Action> {
    if rest.len() == 1 && (rest[0] == "--help" || rest[0] == "-h") {
        return Ok(Action::Print(EXPORT_HELP.to_owned()));
    }
    let mut target: Option<ExportTarget> = None;
    let mut format: Option<FormatArg> = None;
    let mut artifact_uri: Option<String> = None;
    let mut max_total_us: Option<i64> = None;
    let mut max_module_self_us: Option<i64> = None;
    let mut max_regression_us: Option<i64> = None;
    let mut base: Option<Operand> = None;
    let mut cand: Option<Operand> = None;
    let mut min_us: Option<i64> = None;
    let mut title: Option<String> = None;
    let mut width: Option<u32> = None;
    let mut overrides = LimitOverrides::default();

    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i]
            .to_str()
            .ok_or_else(|| Error::global(2, "E_USAGE"))?;
        if try_parse_limit_flag(arg, rest, i, &mut overrides)? {
            i += 2;
            continue;
        }
        match arg {
            "--to" => {
                if target.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                target = Some(match val {
                    "sarif" => ExportTarget::Sarif,
                    "flamegraph-folded" => ExportTarget::Folded,
                    "svg" => ExportTarget::Svg,
                    _ => return Err(Error::global(2, "E_USAGE")),
                });
                i += 2;
            }
            "--format" => {
                if format.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                format =
                    Some(FormatArg::parse_flag(val).ok_or_else(|| Error::global(2, "E_USAGE"))?);
                i += 2;
            }
            "--artifact-uri" => {
                if artifact_uri.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                if !export::validate_artifact_uri(val) {
                    return Err(Error::global(2, "E_USAGE"));
                }
                artifact_uri = Some(val.to_owned());
                i += 2;
            }
            "--max-total-us" => {
                if max_total_us.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                max_total_us = Some(parse_nonneg_i64(val)?);
                i += 2;
            }
            "--max-module-self-us" => {
                if max_module_self_us.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                max_module_self_us = Some(parse_nonneg_i64(val)?);
                i += 2;
            }
            "--max-regression-us" => {
                if max_regression_us.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                max_regression_us = Some(parse_nonneg_i64(val)?);
                i += 2;
            }
            "--base" => {
                if base.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                base = Some(Operand::from_os(&rest[i + 1]));
                i += 2;
            }
            "--cand" => {
                if cand.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                cand = Some(Operand::from_os(&rest[i + 1]));
                i += 2;
            }
            "--min-us" => {
                if min_us.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                min_us = Some(parse_nonneg_i64(val)?);
                i += 2;
            }
            "--title" => {
                if title.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                if !export::validate_svg_title(val) {
                    return Err(Error::global(2, "E_USAGE"));
                }
                title = Some(val.to_owned());
                i += 2;
            }
            "--width" => {
                if width.is_some() || i + 1 >= rest.len() {
                    return Err(Error::global(2, "E_USAGE"));
                }
                let val = rest[i + 1]
                    .to_str()
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
                width = Some(parse_svg_width(val)?);
                i += 2;
            }
            _ => return Err(Error::global(2, "E_USAGE")),
        }
    }

    let target = target.ok_or_else(|| Error::global(2, "E_USAGE"))?;
    let format = format.unwrap_or(FormatArg::Auto);
    let limits = overrides.resolve(format)?;

    match target {
        ExportTarget::Sarif => {
            if min_us.is_some() || title.is_some() || width.is_some() {
                return Err(Error::global(2, "E_USAGE"));
            }
            let pair = validate_pair(base, cand)?;
            if max_regression_us.is_some() && pair.is_none() {
                return Err(Error::global(2, "E_USAGE"));
            }
            Ok(Action::Export(ExportAction::Sarif {
                format,
                limits,
                pair,
                opts: SarifOptions {
                    artifact_uri,
                    max_total_us,
                    max_module_self_us,
                    max_regression_us,
                },
            }))
        }
        ExportTarget::Folded => {
            if artifact_uri.is_some()
                || max_total_us.is_some()
                || max_module_self_us.is_some()
                || max_regression_us.is_some()
                || base.is_some()
                || cand.is_some()
                || title.is_some()
                || width.is_some()
            {
                return Err(Error::global(2, "E_USAGE"));
            }
            Ok(Action::Export(ExportAction::Folded {
                format,
                limits,
                min_us: min_us.unwrap_or(1),
            }))
        }
        ExportTarget::Svg => {
            if artifact_uri.is_some()
                || max_total_us.is_some()
                || max_module_self_us.is_some()
                || max_regression_us.is_some()
                || base.is_some()
                || cand.is_some()
            {
                return Err(Error::global(2, "E_USAGE"));
            }
            Ok(Action::Export(ExportAction::Svg {
                format,
                limits,
                opts: SvgOptions {
                    title: title.unwrap_or_else(|| "py-import-xray import icicle".to_owned()),
                    width: width.unwrap_or(1200),
                    min_us: min_us.unwrap_or(1),
                },
            }))
        }
    }
}

/// Fail-closed regular-file open policy:
/// 1. Pre-open `fs::metadata` (follows caller-named symlinks) MUST report a regular file,
///    rejecting FIFOs, character/block devices, sockets, and directories without calling open(2).
/// 2. Post-open `file.metadata` MUST still report a regular file with matching `(dev, ino)`.
/// 3. Wraps the handle in a bounded `BufReader` capped at `max_bytes + 1`.
pub fn open_regular_file(path: &Path, max_bytes: usize) -> Result<BufReader<Take<File>>> {
    let pre_meta = fs::metadata(path).map_err(|_| Error::global(5, "E_READ"))?;
    if !pre_meta.file_type().is_file() {
        return Err(Error::global(5, "E_READ"));
    }
    let file = File::open(path).map_err(|_| Error::global(5, "E_READ"))?;
    let opened_meta = file.metadata().map_err(|_| Error::global(5, "E_READ"))?;
    if !opened_meta.file_type().is_file()
        || (opened_meta.dev(), opened_meta.ino()) != (pre_meta.dev(), pre_meta.ino())
    {
        return Err(Error::global(5, "E_READ"));
    }
    let cap = (max_bytes as u64).saturating_add(1);
    Ok(BufReader::with_capacity(8192, file.take(cap)))
}

fn parse_stdin(format: FormatArg, limits: Limits) -> Result<Trace> {
    let stdin = io::stdin();
    let reader = BufReader::with_capacity(8192, stdin.lock());
    trace::parse_reader(reader, format, limits)
}

fn parse_operand(operand: &Operand, format: FormatArg, limits: Limits) -> Result<Trace> {
    match operand {
        Operand::Stdin => parse_stdin(format, limits),
        Operand::File(path) => {
            let reader = open_regular_file(path, limits.max_bytes)?;
            trace::parse_reader(reader, format, limits)
        }
    }
}

fn run() -> Result<RunOutput> {
    let action = parse_args(env::args_os().skip(1).collect())?;
    match action {
        Action::Print(stdout) => Ok(RunOutput {
            exit_code: 0,
            stdout,
        }),
        Action::Report {
            json,
            format,
            limits,
        } => {
            let trace = parse_stdin(format, limits)?;
            let stdout = report::render(&trace, json, limits)?;
            Ok(RunOutput {
                exit_code: 0,
                stdout,
            })
        }
        Action::Diff {
            json,
            format,
            limits,
            min_delta_us,
            base,
            cand,
        } => {
            let base_trace = parse_operand(&base, format, limits)?;
            let cand_trace = parse_operand(&cand, format, limits)?;
            let diff_report = diff::compute(&base_trace, &cand_trace, min_delta_us)?;
            let stdout = diff::render(&diff_report, &cand_trace, json, limits)?;
            Ok(RunOutput {
                exit_code: 0,
                stdout,
            })
        }
        Action::Analyze {
            json,
            format,
            limits,
            top,
        } => {
            let trace = parse_stdin(format, limits)?;
            let analysis = analyze::analyze(&trace, top)?;
            let stdout = analyze::render(&analysis, json, limits)?;
            Ok(RunOutput {
                exit_code: 0,
                stdout,
            })
        }
        Action::Check {
            json,
            format,
            limits,
            pair,
            config,
        } => {
            let outcome = match pair {
                Some((base_op, cand_op)) => {
                    let base_trace = parse_operand(&base_op, format, limits)?;
                    let cand_trace = parse_operand(&cand_op, format, limits)?;
                    check::check(Some(&base_trace), &cand_trace, config)?
                }
                None => {
                    let trace = parse_stdin(format, limits)?;
                    check::check(None, &trace, config)?
                }
            };
            let exit_code = if outcome.passed { 0 } else { 1 };
            let stdout = check::render(&outcome, json, limits)?;
            Ok(RunOutput { exit_code, stdout })
        }
        Action::Export(export_action) => match export_action {
            ExportAction::Sarif {
                format,
                limits,
                pair,
                opts,
            } => {
                let stdout = match pair {
                    Some((base_op, cand_op)) => {
                        let base_trace = parse_operand(&base_op, format, limits)?;
                        let cand_trace = parse_operand(&cand_op, format, limits)?;
                        export::to_sarif(Some(&base_trace), &cand_trace, &opts, limits)?
                    }
                    None => {
                        let trace = parse_stdin(format, limits)?;
                        export::to_sarif(None, &trace, &opts, limits)?
                    }
                };
                Ok(RunOutput {
                    exit_code: 0,
                    stdout,
                })
            }
            ExportAction::Folded {
                format,
                limits,
                min_us,
            } => {
                let trace = parse_stdin(format, limits)?;
                let stdout = export::to_folded(&trace, min_us, limits)?;
                Ok(RunOutput {
                    exit_code: 0,
                    stdout,
                })
            }
            ExportAction::Svg {
                format,
                limits,
                opts,
            } => {
                let trace = parse_stdin(format, limits)?;
                let stdout = export::to_svg(&trace, &opts, limits)?;
                Ok(RunOutput {
                    exit_code: 0,
                    stdout,
                })
            }
        },
    }
}

fn send(mut stream: impl Write, bytes: &[u8]) -> io::Result<()> {
    stream.write_all(bytes)?;
    loop {
        match stream.flush() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

pub fn main_entry() -> ExitCode {
    let result = run().and_then(|output| {
        send(io::stdout().lock(), output.stdout.as_bytes())
            .map_err(|_| Error::global(5, "E_WRITE"))?;
        Ok(output.exit_code)
    });
    match result {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            let message = format!("error {} line={}\n", err.code, err.line);
            let _ = send(io::stderr().lock(), message.as_bytes());
            ExitCode::from(err.status)
        }
    }
}
