#![forbid(unsafe_code)]

pub mod analyze;
pub mod check;
pub mod cli;
pub mod diff;
pub mod export;
pub mod limits;
pub mod report;
pub mod trace;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub status: u8,
    pub code: &'static str,
    pub line: usize,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub const INTERNAL: Self = Self::global(5, "E_INTERNAL");

    pub const fn global(status: u8, code: &'static str) -> Self {
        Self {
            status,
            code,
            line: 0,
        }
    }

    pub const fn data(code: &'static str, line: usize) -> Self {
        Self {
            status: 3,
            code,
            line,
        }
    }

    pub const fn limit(code: &'static str, line: usize) -> Self {
        Self {
            status: 4,
            code,
            line,
        }
    }
}
