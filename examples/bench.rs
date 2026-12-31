#![forbid(unsafe_code)]

use py_import_xray::analyze;
use py_import_xray::diff;
use py_import_xray::export::{self, SarifOptions, SvgOptions};
use py_import_xray::limits::{Limits, HARD_MAX_BYTES, HARD_MAX_OUTPUT_BYTES};
use py_import_xray::report;
use py_import_xray::trace::{self, FormatArg};
use std::env;
use std::fmt::Write as _;
use std::io::{self, BufReader, Read, Write as _};
use std::process::ExitCode;
use std::time::Instant;

const HEADER: &str = "import time: self [us] | cumulative | imported package\n";

struct DeepChainStream {
    max_depth: usize,
    emitted_header: bool,
    next_depth: Option<usize>,
    buf: Vec<u8>,
    pos: usize,
    bytes_emitted: usize,
}

impl DeepChainStream {
    fn new(max_depth: usize) -> Self {
        Self {
            max_depth,
            emitted_header: false,
            next_depth: Some(max_depth),
            buf: Vec::new(),
            pos: 0,
            bytes_emitted: 0,
        }
    }

    fn refill(&mut self) {
        self.buf.clear();
        self.pos = 0;
        if !self.emitted_header {
            self.emitted_header = true;
            self.buf.extend_from_slice(HEADER.as_bytes());
            return;
        }
        let Some(d) = self.next_depth else {
            return;
        };
        let cum = self.max_depth + 1 - d;
        let _ = write!(self.buf, "import time: 1 | {cum} | ");
        let start = self.buf.len();
        self.buf.resize(start + d * 2, b' ');
        self.buf.extend_from_slice(b"a\n");
        self.next_depth = d.checked_sub(1);
    }
}

impl Read for DeepChainStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.buf.len() {
            self.refill();
            if self.buf.is_empty() {
                return Ok(0);
            }
        }
        let avail = &self.buf[self.pos..];
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.pos += n;
        self.bytes_emitted += n;
        Ok(n)
    }
}

fn gen_balanced_tree(rows: usize, bump: i64) -> Vec<u8> {
    // Emit groups of 10 rows: 9 children under 1 root -> exact `rows` rows when divisible by 10.
    let groups = rows / 10;
    let mut s = String::with_capacity(rows * 56);
    s.push_str(HEADER);
    for g in 0..groups {
        let mut child_sum: i64 = 0;
        for c in 0..9 {
            let v = 10 + ((g + c) % 50) as i64 + bump;
            child_sum += v;
            let _ = writeln!(s, "import time: {v} | {v} |   pkg{}.mod{c}", g % 32);
        }
        let root_self = 25 + (g % 20) as i64;
        let root_inc = root_self + child_sum;
        let _ = writeln!(s, "import time: {root_self} | {root_inc} | root{g}");
    }
    s.into_bytes()
}

fn gen_wide_trace(rows: usize) -> Vec<u8> {
    let mut s = String::with_capacity(rows * 48);
    s.push_str(HEADER);
    for i in 0..rows {
        let v = 1 + (i % 1000) as i64;
        let _ = writeln!(s, "import time: {v} | {v} | pkg{}.m{i}", i % 64);
    }
    s.into_bytes()
}

fn parse_max_ms() -> Result<Option<u128>, &'static str> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [] => Ok(None),
        [flag, val] if flag == "--max-ms" => {
            let n = val.parse::<u128>().map_err(|_| "invalid --max-ms value")?;
            if n == 0 {
                return Err("--max-ms must be >= 1");
            }
            Ok(Some(n))
        }
        _ => Err("usage: bench [--max-ms <N>]"),
    }
}

fn print_metric(name: &str, rows: usize, bytes: usize, elapsed_ns: u128) {
    let secs = (elapsed_ns.max(1) as f64) / 1_000_000_000.0;
    let rows_per_s = (rows as f64) / secs;
    let mib_per_s = (bytes as f64) / (1024.0 * 1024.0) / secs;
    let ms = (elapsed_ns as f64) / 1_000_000.0;
    println!("{name:<28} rows={rows:>6} bytes={bytes:>10} elapsed_ms={ms:>8.2} rows/s={rows_per_s:>10.0} MiB/s={mib_per_s:>7.2}");
}

fn main() -> ExitCode {
    let max_ms = match parse_max_ms() {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("bench: error: {msg}");
            return ExitCode::from(2);
        }
    };

    let lim = Limits::for_format(FormatArg::Cpy3ImportTime);
    let total_start = Instant::now();

    // (a) 10,000-row balanced tree parse + report
    let balanced_a = gen_balanced_tree(10_000, 0);
    let t0 = Instant::now();
    let tr_a = trace::parse_slice(&balanced_a, FormatArg::Cpy3ImportTime, lim).expect("parse a");
    let rep = report::render(&tr_a, true, lim).expect("report a");
    assert!(!rep.is_empty());
    print_metric(
        "balanced_10k_parse_report",
        tr_a.events.len(),
        balanced_a.len(),
        t0.elapsed().as_nanos(),
    );

    // (b) 50,000-row wide trace parse
    let wide = gen_wide_trace(50_000);
    let t1 = Instant::now();
    let tr_wide = trace::parse_slice(&wide, FormatArg::Cpy3ImportTime, lim).expect("parse wide");
    print_metric(
        "wide_50k_parse",
        tr_wide.events.len(),
        wide.len(),
        t1.elapsed().as_nanos(),
    );

    // (c) 10,000-deep streaming Read generator parse + analyze
    let deep_lim = Limits {
        max_bytes: HARD_MAX_BYTES,
        max_nodes: 10_001,
        max_line_bytes: 32_768,
        max_depth: 10_000,
        max_name_bytes: 256,
        max_output_bytes: HARD_MAX_OUTPUT_BYTES,
    };
    let t2 = Instant::now();
    let mut reader = BufReader::with_capacity(8192, DeepChainStream::new(10_000));
    let tr_deep =
        trace::parse_reader(&mut reader, FormatArg::Cpy3ImportTime, deep_lim).expect("parse deep");
    let an_deep = analyze::analyze(&tr_deep, None).expect("analyze deep");
    assert_eq!(an_deep.heaviest_chain.nodes.len(), 10_001);
    print_metric(
        "deep_10k_stream_analyze",
        tr_deep.events.len(),
        reader.get_ref().bytes_emitted,
        t2.elapsed().as_nanos(),
    );

    // (d) 10,000-row diff
    let balanced_b = gen_balanced_tree(10_000, 3);
    let tr_b = trace::parse_slice(&balanced_b, FormatArg::Cpy3ImportTime, lim).expect("parse b");
    let t3 = Instant::now();
    let d_rep = diff::compute(&tr_a, &tr_b, 0).expect("diff compute");
    let d_out = diff::render(&d_rep, &tr_b, true, lim).expect("diff render");
    assert!(!d_out.is_empty());
    print_metric(
        "diff_10k_json",
        tr_a.events.len() + tr_b.events.len(),
        balanced_a.len() + balanced_b.len(),
        t3.elapsed().as_nanos(),
    );

    // (e) 10,000-row export (SARIF + folded + SVG)
    let t4 = Instant::now();
    let sarif = export::to_sarif(None, &tr_a, &SarifOptions::default(), lim).expect("sarif");
    let folded = export::to_folded(&tr_a, 1, lim).expect("folded");
    let svg = export::to_svg(&tr_a, &SvgOptions::default(), lim).expect("svg");
    assert!(!sarif.is_empty() && !folded.is_empty() && !svg.is_empty());
    print_metric(
        "export_10k_sarif_fold_svg",
        tr_a.events.len(),
        balanced_a.len(),
        t4.elapsed().as_nanos(),
    );

    let total_ms = total_start.elapsed().as_millis();
    println!("total_elapsed_ms={total_ms}");

    if let Some(ceiling) = max_ms {
        if total_ms > ceiling {
            eprintln!("bench: FAIL total_elapsed_ms={total_ms} > max_ms={ceiling}");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}
