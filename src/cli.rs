use crate::report;
use crate::trace::{self, FormatArg};
use crate::{Error, Result};
use std::env;
use std::io::{self, Read, Write};
use std::process::ExitCode;

const FROZEN_USAGE: &str = "usage: py-import-xray report [--json] < trace\n";

const GENERAL_HELP: &str = "\
py-import-xray: offline Python import-time trace analyzer

Usage:
  py-import-xray --help
  py-import-xray -h | help [report]
  py-import-xray report [--json] [--format <cpy314-post|cpy3-importtime|auto>] < trace

Dialects:
  cpy314-post      Synthetic v0.1 grammar (default for report; real CPython 3.14.0
                   formatting and cache spelling are unverified)
  cpy3-importtime  Grammar observed on CPython 3.12.3 -X importtime (level 1) on
                   x86_64 Linux; skips clean UTF-8 stderr noise lines, fails closed
                   on glued 'import time:' substrings
  auto             Routes traces containing cached rows strictly to cpy314-post/1
                   (enforcing all v0.1 bounds), otherwise cpy3-importtime/1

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

enum Action {
    Print(String),
    Report { json: bool, format: FormatArg },
}

fn parse_args(raw_args: Vec<std::ffi::OsString>) -> Result<Action> {
    let mut args = Vec::with_capacity(raw_args.len());
    for raw in raw_args {
        let s = raw.into_string().map_err(|_| Error::global(2, "E_USAGE"))?;
        args.push(s);
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match refs.as_slice() {
        [] => Err(Error::global(2, "E_USAGE")),
        ["--help"] => Ok(Action::Print(FROZEN_USAGE.to_owned())),
        ["-h"] | ["help"] => Ok(Action::Print(GENERAL_HELP.to_owned())),
        ["help", "report"] | ["report", "--help"] | ["report", "-h"] => {
            Ok(Action::Print(REPORT_HELP.to_owned()))
        }
        ["report", rest @ ..] => parse_report_flags(rest),
        _ => Err(Error::global(2, "E_USAGE")),
    }
}

fn parse_report_flags(rest: &[&str]) -> Result<Action> {
    let mut json = false;
    let mut format: Option<FormatArg> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i] {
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
                let parsed = FormatArg::parse_flag(rest[i + 1])
                    .ok_or_else(|| Error::global(2, "E_USAGE"))?;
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

fn run() -> Result<String> {
    let action = parse_args(env::args_os().skip(1).collect())?;
    match action {
        Action::Print(text) => Ok(text),
        Action::Report { json, format } => {
            let input = read_stdin_bounded(format.default_max_bytes())?;
            let trace = trace::parse_with_format(&input, format)?;
            report::render(&trace, json)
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
