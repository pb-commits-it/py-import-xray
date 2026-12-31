#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    py_import_xray::cli::main_entry()
}
