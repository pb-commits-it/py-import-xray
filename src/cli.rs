use crate::analyze;
use crate::diff;
use crate::report;
use crate::trace::{self, FormatArg};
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
  py-import-xray -h | help [report|diff|analyze]
  py-import-xray report [--json] [--format <cpy314-post|cpy3-importtime|auto>] < trace
  py-import-xray diff [--json] [--format <auto|cpy3-importtime|cpy314-post>] [--min-delta-us <N>] <base> <cand>
  py-import-xray analyze [--json] [--format <auto|cpy3-importtime|cpy314-post>] [--top <N>] < trace

Dialects:
  cpy314-post      Synthetic v0.1 grammar (default for report; real CPython 3.14.0
                   formatting and cache spelling are unverified)
  cpy3-importtime  Grammar observed on CPython 3.12.3 -X importtime (level 1) on
                   x86_64 Linux; skips clean UTF-8 stderr noise lines, fails closed
                   on glued 'import time:' substrings
  auto             Routes traces containing cached rows strictly to cpy314-post/1
                   (enforcing all v0.1 bounds), otherwise cpy3-importtime/1

File operands:
  diff opens only caller-supplied regular files (following caller-named symlinks to
  regular files only; pre-open metadata + post-open (dev, ino) checks reject FIFOs,
  devices, sockets, and directories without blocking). Trace contents never produce
  filesystem paths.

Attribution caveats:
  Failed imports emit timed rows; dynamic importlib.import_module calls omit the
  parent row; forked children share stderr; multi-threaded runs and LazyLoader can
  skew attribution. Observations cannot establish cause, wall time, or savings.
";

const REPORT_HELP: &str = "\
Usage:
  py-import-xray report [--json] [--format <cpy314-post|cpy3-importtime|auto>] < trace

Reads one finite trace stream from standard input and emits either a text tree
and name-sum table or compact JSON (schema py-import-xray/1).

Flags:
  --json            Emit compact single-line JSON instead of text
  --format <fmt>    Input dialect: cpy314-post (default), cpy3-importtime, or auto
  --help, -h        Show this help text without reading stdin

Caveats:
  critical_path remains unknown in report output. Failed imports, dynamic
  importlib.import_module calls, forked children sharing stderr, multi-threaded
  execution, and LazyLoader can affect recorded rows.
  Observations cannot establish cause, wall time, or savings.
";

const DIFF_HELP: &str = "\
Usage:
  py-import-xray diff [--json] [--format <auto|cpy3-importtime|cpy314-post>] [--min-delta-us <N>] <base> <cand>

Compares two import traces (base vs candidate) and reports self/max-inclusive
deltas, new transitive imports with parent chains, new roots, removed imports,
and depth shifts (schema py-import-xray-diff/1).

Flags:
  --json              Emit compact single-line JSON instead of text
  --format <fmt>      Input dialect: auto (default), cpy3-importtime, or cpy314-post
  --min-delta-us <N>  Filter module rows to |delta_self| >= N or |delta_max_inclusive| >= N (default 0)
  --help, -h          Show this help text without reading stdin

Operands:
  <base> <cand>       Regular file paths (or '-' for stdin on at most one operand).
                      Non-regular files (FIFOs, devices, sockets, directories) fail
                      closed with E_READ (exit 5) without blocking.

Caveats:
  Observations cannot establish cause, wall time, or savings.
";

const ANALYZE_HELP: &str = "\
Usage:
  py-import-xray analyze [--json] [--format <auto|cpy3-importtime|cpy314-post>] [--top <N>] < trace

Extracts the heaviest inclusive descent chain (heaviest_chain), top-level package
self-time rollups, and import anomaly diagnostics (schema py-import-xray-analyze/1).

Flags:
  --json            Emit compact single-line JSON instead of text
  --format <fmt>    Input dialect: auto (default), cpy3-importtime, or cpy314-post
  --top <N>         Limit package rollup table to top N packages (N >= 1)
  --help, -h        Show this help text without reading stdin

Caveats:
  critical_path remains unknown in all outputs. Single-threaded imports execute
  sequentially, so every timed import contributes to wall time, not only
  heaviest_chain. Failed imports emit timed rows (so duplicate_timed_import often
  indicates retried failures or interleaved streams); importlib.import_module omits
  the parent row; forked children share stderr; multi-threaded execution and
  LazyLoader can skew attribution.
  Observations cannot establish cause, wall time, or savings.
";

#[derive(Debug, Clone)]
pub(crate) enum Operand {
    Stdin,
    File(PathBuf),
}

enum Action {
    Print(String),
    Report {
        json: bool,
        format: FormatArg,
    },
    Diff {
        json: bool,
        format: FormatArg,
        min_delta_us: i64,
        base: Operand,
        cand: Operand,
    },
    Analyze {
        json: bool,
        format: FormatArg,
        top: Option<usize>,
    },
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
                    _ => Err(Error::global(2, "E_USAGE")),
                };
            }
            Err(Error::global(2, "E_USAGE"))
        }
        "report" => parse_report_flags(&raw_args[1..]),
        "diff" => parse_diff_flags(&raw_args[1..]),
        "analyze" => parse_analyze_flags(&raw_args[1..]),
        _ => Err(Error::global(2, "E_USAGE")),
    }
}

fn parse_report_flags(rest: &[OsString]) -> Result<Action> {
    if rest.len() == 1 && (rest[0] == "--help" || rest[0] == "-h") {
        return Ok(Action::Print(REPORT_HELP.to_owned()));
    }
    let mut json = false;
    let mut format: Option<FormatArg> = None;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i]
            .to_str()
            .ok_or_else(|| Error::global(2, "E_USAGE"))?;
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
    Ok(Action::Report {
        json,
        format: format.unwrap_or(FormatArg::Cpy314Post),
    })
}

fn parse_diff_flags(rest: &[OsString]) -> Result<Action> {
    if rest.len() == 1 && (rest[0] == "--help" || rest[0] == "-h") {
        return Ok(Action::Print(DIFF_HELP.to_owned()));
    }
    let mut json = false;
    let mut format: Option<FormatArg> = None;
    let mut min_delta_us: Option<i64> = None;
    let mut operands: Vec<Operand> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let raw = &rest[i];
        if let Some(s) = raw.to_str() {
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
    Ok(Action::Diff {
        json,
        format: format.unwrap_or(FormatArg::Auto),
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
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i]
            .to_str()
            .ok_or_else(|| Error::global(2, "E_USAGE"))?;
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
    Ok(Action::Analyze {
        json,
        format: format.unwrap_or(FormatArg::Auto),
        top,
    })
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

fn read_stdin_bounded(max_bytes: usize) -> Result<Vec<u8>> {
    // Take stops at the first excess byte even if the producer never closes.
    let mut input = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    io::stdin()
        .lock()
        .take(cap)
        .read_to_end(&mut input)
        .map_err(|_| Error::global(5, "E_READ"))?;
    if input.len() > max_bytes {
        return Err(Error::limit("E_BYTES", 0));
    }
    Ok(input)
}

fn read_operand_bounded(operand: &Operand, max_bytes: usize) -> Result<Vec<u8>> {
    match operand {
        Operand::Stdin => read_stdin_bounded(max_bytes),
        Operand::File(path) => {
            let mut reader = open_regular_file(path, max_bytes)?;
            let mut input = Vec::new();
            reader
                .read_to_end(&mut input)
                .map_err(|_| Error::global(5, "E_READ"))?;
            if input.len() > max_bytes {
                return Err(Error::limit("E_BYTES", 0));
            }
            Ok(input)
        }
    }
}

fn run() -> Result<String> {
    let action = parse_args(env::args_os().skip(1).collect())?;
    match action {
        Action::Print(text) => Ok(text),
        Action::Report { json, format } => {
            let input = read_stdin_bounded(format.default_max_bytes())?;
            let trace = trace::parse_with_format(&input, format)?;
            report::render(&trace, json)
        }
        Action::Diff {
            json,
            format,
            min_delta_us,
            base,
            cand,
        } => {
            let max_bytes = format.default_max_bytes();
            let base_bytes = read_operand_bounded(&base, max_bytes)?;
            let cand_bytes = read_operand_bounded(&cand, max_bytes)?;
            let base_trace = trace::parse_with_format(&base_bytes, format)?;
            let cand_trace = trace::parse_with_format(&cand_bytes, format)?;
            let diff_report = diff::compute(&base_trace, &cand_trace, min_delta_us)?;
            diff::render(&diff_report, &cand_trace, json)
        }
        Action::Analyze { json, format, top } => {
            let input = read_stdin_bounded(format.default_max_bytes())?;
            let trace = trace::parse_with_format(&input, format)?;
            let analysis = analyze::analyze(&trace, top)?;
            analyze::render(&analysis, json)
        }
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
        send(io::stdout().lock(), output.as_bytes()).map_err(|_| Error::global(5, "E_WRITE"))
    });
    if let Err(err) = result {
        let message = format!("error {} line={}\n", err.code, err.line);
        let _ = send(io::stderr().lock(), message.as_bytes());
        return ExitCode::from(err.status);
    }
    ExitCode::SUCCESS
}
