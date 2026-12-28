#![forbid(unsafe_code)]

mod report;
mod trace;

use std::env;
use std::io::{self, Read, Write};
use std::process::ExitCode;

const USAGE: &str = "usage: py-import-xray report [--json] < trace\n";
const INPUT_LIMIT: usize = 262_144;

struct Error {
    status: u8,
    code: &'static str,
    line: usize,
}

type Result<T> = std::result::Result<T, Error>;

impl Error {
    const INTERNAL: Self = Self::global(5, "E_INTERNAL");

    const fn global(status: u8, code: &'static str) -> Self {
        Self {
            status,
            code,
            line: 0,
        }
    }

    fn data(code: &'static str, line: usize) -> Self {
        Self {
            status: 3,
            code,
            line,
        }
    }

    fn limit(code: &'static str, line: usize) -> Self {
        Self {
            status: 4,
            code,
            line,
        }
    }
}

fn run() -> Result<String> {
    let mut args = env::args_os().skip(1);
    let json = match (args.next(), args.next(), args.next()) {
        (Some(cmd), None, None) if cmd == "--help" => return Ok(USAGE.into()),
        (Some(cmd), None, None) if cmd == "report" => false,
        (Some(cmd), Some(flag), None) if cmd == "report" && flag == "--json" => true,
        _ => return Err(Error::global(2, "E_USAGE")),
    };

    // Take stops at the first excess byte even if the producer never closes.
    // read_to_end and write_all retry interrupted operations.
    let mut input = Vec::with_capacity(INPUT_LIMIT + 1);
    io::stdin()
        .lock()
        .take((INPUT_LIMIT + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|_| Error::global(5, "E_READ"))?;
    if input.len() > INPUT_LIMIT {
        return Err(Error::limit("E_BYTES", 0));
    }
    report::render(&trace::parse(&input)?, json)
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

fn main() -> ExitCode {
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
