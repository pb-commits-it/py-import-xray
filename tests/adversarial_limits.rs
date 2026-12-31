#![forbid(unsafe_code)]

use py_import_xray::analyze;
use py_import_xray::check::{self, CheckConfig};
use py_import_xray::diff;
use py_import_xray::export::{self, SarifOptions, SvgOptions};
use py_import_xray::limits::{
    Limits, HARD_MAX_BYTES, HARD_MAX_DEPTH, HARD_MAX_LINE_BYTES, HARD_MAX_NODES,
    HARD_MAX_OUTPUT_BYTES,
};
use py_import_xray::report;
use py_import_xray::trace::{self, FormatArg};
use std::io::{self, BufReader, Read, Write};
use std::panic::{self, AssertUnwindSafe};
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_py-import-xray");
const HEADER: &str = "import time: self [us] | cumulative | imported package\n";

/// O(1)-memory streaming reader synthesizing a valid `(max_depth + 1)`-node chain
/// (`depth = max_depth..=0`) without materializing ~100 MiB in RAM.
struct DeepChainReader {
    max_depth: usize,
    distinct_names: bool,
    emitted_header: bool,
    next_depth: Option<usize>,
    line_buf: Vec<u8>,
    pos: usize,
    total_emitted: usize,
}

impl DeepChainReader {
    fn new(max_depth: usize, distinct_names: bool) -> Self {
        Self {
            max_depth,
            distinct_names,
            emitted_header: false,
            next_depth: Some(max_depth),
            line_buf: Vec::new(),
            pos: 0,
            total_emitted: 0,
        }
    }

    fn refill(&mut self) {
        self.line_buf.clear();
        self.pos = 0;
        if !self.emitted_header {
            self.emitted_header = true;
            self.line_buf.extend_from_slice(HEADER.as_bytes());
            return;
        }
        let Some(d) = self.next_depth else {
            return;
        };
        let cum = self.max_depth + 1 - d;
        let _ = write!(self.line_buf, "import time: 1 | {cum} | ");
        let spaces = d * 2;
        let start = self.line_buf.len();
        self.line_buf.resize(start + spaces, b' ');
        if self.distinct_names {
            let _ = writeln!(self.line_buf, "m{d}");
        } else {
            self.line_buf.extend_from_slice(b"a\n");
        }
        self.next_depth = d.checked_sub(1);
    }
}

impl Read for DeepChainReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.line_buf.len() {
            self.refill();
            if self.line_buf.is_empty() {
                return Ok(0);
            }
        }
        let avail = &self.line_buf[self.pos..];
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.pos += n;
        self.total_emitted += n;
        Ok(n)
    }
}

fn run_bin(args: &[&str], input: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", "")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn binary");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
    }
    let out = child.wait_with_output().expect("wait child");
    (
        out.status.code().expect("exit code"),
        out.stdout,
        out.stderr,
    )
}

#[test]
fn deep_10000_streaming_on_256k_stack() {
    let handle = std::thread::Builder::new()
        .name("deep-10000".to_owned())
        .stack_size(256 * 1024)
        .spawn(|| {
            let limits = Limits {
                max_bytes: HARD_MAX_BYTES,
                max_nodes: 10_001,
                max_line_bytes: 32_768,
                max_depth: 10_000,
                max_name_bytes: 256,
                max_output_bytes: HARD_MAX_OUTPUT_BYTES,
            };

            let mut reader = BufReader::with_capacity(8192, DeepChainReader::new(10_000, false));
            let trace = trace::parse_reader(&mut reader, FormatArg::Cpy3ImportTime, limits)
                .expect("10000-deep chain must parse");
            assert_eq!(reader.get_ref().total_emitted, 100_268_976);
            assert_eq!(trace.events.len(), 10_001);
            assert_eq!(trace.events[0].depth, 10_000);
            assert_eq!(trace.totals.self_sum_us, Some(10_001));

            let json = report::render(&trace, true, limits).expect("report json");
            assert!(json.starts_with(r#"{"schema":"py-import-xray/1""#));

            let analysis = analyze::analyze(&trace, None).expect("analyze");
            assert_eq!(analysis.heaviest_chain.nodes.len(), 10_001);
            assert_eq!(
                analysis.heaviest_chain.chain_root_inclusive_us,
                Some(10_001)
            );
            let _ = analyze::render(&analysis, true, limits).expect("analyze render");

            let chk = check::check(
                None,
                &trace,
                CheckConfig {
                    max_total_us: Some(50_000),
                    ..CheckConfig::default()
                },
            )
            .expect("check");
            assert!(chk.passed);
            let _ = check::render(&chk, true, limits).expect("check render");

            let sarif = export::to_sarif(None, &trace, &SarifOptions::default(), limits)
                .expect("sarif export");
            assert!(sarif.contains(r#""ruleId":"XRAY004""#));

            let svg = export::to_svg(&trace, &SvgOptions::default(), limits).expect("svg export");
            assert!(svg.starts_with("<svg ") && svg.trim_end().ends_with("</svg>"));

            // Depth 10_001 under max_depth 10_000 cleanly returns E_DEPTH at line 2.
            let over_reader = BufReader::with_capacity(8192, DeepChainReader::new(10_001, false));
            let err = trace::parse_reader(over_reader, FormatArg::Cpy3ImportTime, limits)
                .expect_err("depth 10001 must fail E_DEPTH");
            assert_eq!(err.code, "E_DEPTH");
            assert_eq!(err.line, 2);

            // Folded stacks on 10,000-deep trace under 64 KiB output cap hits E_OUTPUT immediately.
            let tight_out = Limits {
                max_output_bytes: 65_536,
                ..limits
            };
            let fold_err = export::to_folded(&trace, 1, tight_out)
                .expect_err("folded stacks must hit E_OUTPUT");
            assert_eq!(fold_err.code, "E_OUTPUT");

            // 10,000-deep all-new diff under 64 KiB output cap hits E_OUTPUT cleanly without O(n*depth) RAM.
            let base = trace::parse_slice(
                format!("{HEADER}import time: 1 | 1 | base_root\n").as_bytes(),
                FormatArg::Cpy3ImportTime,
                limits,
            )
            .expect("parse base");
            let cand_reader = BufReader::with_capacity(8192, DeepChainReader::new(10_000, true));
            let cand = trace::parse_reader(cand_reader, FormatArg::Cpy3ImportTime, limits)
                .expect("parse 10000-deep distinct cand");
            let diff_rep = diff::compute(&base, &cand, 0).expect("compute diff");
            assert_eq!(diff_rep.new_transitive_imports.len(), 10_000);
            let diff_err = diff::render(&diff_rep, &cand, true, tight_out)
                .expect_err("10000-deep diff must hit E_OUTPUT");
            assert_eq!(diff_err.code, "E_OUTPUT");
        })
        .expect("spawn 256 KiB stack thread");

    handle.join().expect("256 KiB stack thread panicked");
}

#[test]
fn cli_2000_deep_chain_end_to_end() {
    let mut chain = String::with_capacity(4_100_000);
    chain.push_str(HEADER);
    for d in (0..=2_000).rev() {
        let cum = 2_001 - d;
        chain.push_str(&format!("import time: 1 | {cum} | {}a\n", "  ".repeat(d)));
    }
    let bytes = chain.as_bytes();
    assert_eq!(bytes.len(), 4_052_974);

    let limit_flags = [
        "--format",
        "cpy3-importtime",
        "--max-depth",
        "2000",
        "--max-nodes",
        "2001",
        "--max-line-bytes",
        "8192",
        "--max-bytes",
        "8388608",
        "--max-output-bytes",
        "8388608",
    ];

    let cmds: &[Vec<&str>] = &[
        [&["report"][..], &limit_flags].concat(),
        [&["report", "--json"][..], &limit_flags].concat(),
        [&["analyze", "--json"][..], &limit_flags].concat(),
        [&["check", "--max-total-us", "5000"][..], &limit_flags].concat(),
        [&["export", "--to", "sarif"][..], &limit_flags].concat(),
        [&["export", "--to", "svg"][..], &limit_flags].concat(),
    ];

    for args in cmds {
        let (code, stdout, stderr) = run_bin(args, bytes);
        assert_eq!(
            code,
            0,
            "2000-deep CLI {args:?} failed: {}",
            String::from_utf8_lossy(&stderr)
        );
        assert!(stderr.is_empty());
        assert!(!stdout.is_empty());
    }

    // 2001-deep exits 4 with E_DEPTH at line 2.
    let mut over = String::with_capacity(4_100_000);
    over.push_str(HEADER);
    for d in (0..=2_001).rev() {
        let cum = 2_002 - d;
        over.push_str(&format!("import time: 1 | {cum} | {}a\n", "  ".repeat(d)));
    }
    let mut over_args = vec!["report"];
    over_args.extend_from_slice(&limit_flags);
    let (code, stdout, stderr) = run_bin(&over_args, over.as_bytes());
    assert_eq!(code, 4);
    assert!(stdout.is_empty());
    assert_eq!(stderr, b"error E_DEPTH line=2\n");
}

#[test]
fn cpy314_post_tighten_only_and_hard_ceilings() {
    // Tighten-only applies to BOTH default `report` and explicit `--format cpy314-post`!
    for args in [
        &["report", "--max-depth", "33"][..],
        &["report", "--format", "cpy314-post", "--max-depth", "33"][..],
        &["report", "--max-bytes", "262145"][..],
        &["report", "--max-nodes", "2049"][..],
        &["report", "--max-line-bytes", "513"][..],
        &["report", "--max-output-bytes", "2097153"][..],
        &["report", "--max-depth", "0"][..],
        // Above hard ceilings for cpy3-importtime / auto -> E_USAGE
        &[
            "report",
            "--format",
            "cpy3-importtime",
            "--max-depth",
            "10241",
        ][..],
        &["report", "--format", "auto", "--max-bytes", "134217729"][..],
        &["report", "--format", "auto", "--max-nodes", "500001"][..],
        &["report", "--format", "auto", "--max-line-bytes", "65537"][..],
        &[
            "report",
            "--format",
            "auto",
            "--max-output-bytes",
            "134217729",
        ][..],
    ] {
        let (code, stdout, stderr) = run_bin(args, b"");
        assert_eq!(code, 2, "expected E_USAGE for {args:?}");
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"error E_USAGE line=0\n");
    }

    // Tightening depth to 16 under default report and explicit cpy314-post rejects depth 17.
    let mut d17 = HEADER.to_owned();
    for d in (0..=17).rev() {
        d17.push_str(&format!(
            "import time: 1 | {} | {}m\n",
            18 - d,
            "  ".repeat(d)
        ));
    }
    for args in [
        &["report", "--max-depth", "16"][..],
        &["report", "--format", "cpy314-post", "--max-depth", "16"][..],
    ] {
        let (code, stdout, stderr) = run_bin(args, d17.as_bytes());
        assert_eq!(code, 4, "expected E_DEPTH for {args:?}");
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"error E_DEPTH line=2\n");
    }

    // Sanity check compile-time hard ceilings match spec.
    assert_eq!(HARD_MAX_BYTES, 134_217_728);
    assert_eq!(HARD_MAX_NODES, 500_000);
    assert_eq!(HARD_MAX_LINE_BYTES, 65_536);
    assert_eq!(HARD_MAX_DEPTH, 10_240);
    assert_eq!(HARD_MAX_OUTPUT_BYTES, 134_217_728);
}

#[test]
fn auto_rejects_out_of_v1_cached_traces() {
    let limits = Limits::for_format(FormatArg::Auto);

    // Cached + depth 33 -> E_DEPTH
    let mut deep = HEADER.to_owned();
    deep.push_str("import time: cached | cached | sys\n");
    for d in (0..=33).rev() {
        deep.push_str(&format!(
            "import time: 1 | {} | {}a\n",
            34 - d,
            "  ".repeat(d)
        ));
    }
    let err = trace::parse_slice(deep.as_bytes(), FormatArg::Auto, limits).unwrap_err();
    assert_eq!(err.code, "E_DEPTH");

    // Cached + 2049 rows -> E_ROWS
    let mut rows = HEADER.to_owned();
    rows.push_str("import time: cached | cached | sys\n");
    for _ in 0..2_048 {
        rows.push_str("import time: 1 | 1 | a\n");
    }
    let err = trace::parse_slice(rows.as_bytes(), FormatArg::Auto, limits).unwrap_err();
    assert_eq!(err.code, "E_ROWS");

    // Cached + 513-byte line -> E_LINE
    let long_line = format!(
        "{HEADER}import time: cached | cached | sys\nimport time:{} 1 | 1 | a\n",
        " ".repeat(491)
    );
    let err = trace::parse_slice(long_line.as_bytes(), FormatArg::Auto, limits).unwrap_err();
    assert_eq!(err.code, "E_LINE");

    // Cached + 129-byte name -> E_NAME_SIZE
    let long_name = format!(
        "{HEADER}import time: cached | cached | sys\nimport time: 1 | 1 | {}\n",
        "a".repeat(129)
    );
    let err = trace::parse_slice(long_name.as_bytes(), FormatArg::Auto, limits).unwrap_err();
    assert_eq!(err.code, "E_NAME_SIZE");

    // Cached + >262_144 bytes -> E_BYTES
    let mut big = HEADER.to_owned();
    big.push_str("import time: cached | cached | sys\n");
    let pad = format!("import time:{} 1 | 1 | a\n", " ".repeat(480));
    while big.len() <= 262_144 {
        big.push_str(&pad);
    }
    let err = trace::parse_slice(big.as_bytes(), FormatArg::Auto, limits).unwrap_err();
    assert_eq!(err.code, "E_BYTES");
}

#[test]
fn invalid_bytes_numbers_dos_and_50000_max_12_digit_arithmetic() {
    let formats = [
        FormatArg::Cpy314Post,
        FormatArg::Cpy3ImportTime,
        FormatArg::Auto,
    ];

    // Invalid UTF-8, NUL, bare CR across all formats.
    let bad_payloads: &[&[u8]] = &[
        b"\xc3\n",
        b"\xe2\x82\n",
        b"\xc0\xaf\n",
        b"\xff\n",
        b"banner\0nul\nimport time: self [us] | cumulative | imported package\nimport time: 1 | 1 | a\n",
        b"tqdm 50%\r100%\nimport time: self [us] | cumulative | imported package\nimport time: 1 | 1 | a\n",
        b"import time: self [us] | cumulative | imported package\nimport time: 1 | 1 | a\rb\n",
    ];
    for &fmt in &formats {
        let lim = Limits::for_format(fmt);
        for payload in bad_payloads {
            let err = trace::parse_slice(payload, fmt, lim).expect_err("bad bytes must fail");
            assert_eq!(err.status, 3);
        }
    }

    // Integer overflow & invalid numeric tokens.
    let bad_nums = [
        ("18446744073709551615", "E_NUMBER"),
        ("9223372036854775807", "E_NUMBER"),
        (&"9".repeat(100), "E_NUMBER"),
        ("-0", "E_ROW"),
        ("+1", "E_ROW"),
    ];
    for (tok, expected) in bad_nums {
        let s = format!("{HEADER}import time: 0 | {tok} | a\n");
        let err = trace::parse_slice(
            s.as_bytes(),
            FormatArg::Cpy3ImportTime,
            Limits::for_format(FormatArg::Cpy3ImportTime),
        )
        .unwrap_err();
        assert_eq!(err.code, expected, "token={tok}");
    }

    // 50,000 rows of 999999999999 through parse_reader, analyze (u128 bps), and SVG (u128 scaling).
    let row = "import time: 999999999999 | 999999999999 | pkg.mod_a\n";
    let mut huge = String::with_capacity(HEADER.len() + row.len() * 50_000);
    huge.push_str(HEADER);
    for _ in 0..50_000 {
        huge.push_str(row);
    }
    let lim = Limits::for_format(FormatArg::Cpy3ImportTime);
    let tr = trace::parse_slice(huge.as_bytes(), FormatArg::Cpy3ImportTime, lim)
        .expect("50000 max-12-digit rows must parse");
    assert_eq!(tr.events.len(), 50_000);
    assert_eq!(tr.totals.self_sum_us, Some(49_999_999_999_950_000));
    let an = analyze::analyze(&tr, None).expect("analyze must not overflow");
    assert_eq!(an.packages[0].self_share_bps, Some(10_000));
    let svg = export::to_svg(&tr, &SvgOptions::default(), lim).expect("svg must not overflow");
    assert!(svg.starts_with("<svg ") && svg.trim_end().ends_with("</svg>"));

    // 1 MiB newline-less line against --max-line-bytes 512.
    let mut no_nl = vec![b'x'; 1_048_576];
    let mut lim_line = Limits::for_format(FormatArg::Cpy3ImportTime);
    lim_line.max_line_bytes = 512;
    let err = trace::parse_slice(&no_nl, FormatArg::Cpy3ImportTime, lim_line).unwrap_err();
    assert_eq!(err.code, "E_LINE");
    lim_line.max_bytes = 4096;
    let err = trace::parse_slice(&no_nl, FormatArg::Cpy3ImportTime, lim_line).unwrap_err();
    assert_eq!(err.code, "E_BYTES");
    no_nl.clear();

    // Noise flood against max_bytes = 4096.
    let mut noise_flood = String::new();
    for _ in 0..200 {
        noise_flood.push_str("INFO: harmless stderr noise line 0123456789\n");
    }
    let mut lim_noise = Limits::for_format(FormatArg::Cpy3ImportTime);
    lim_noise.max_bytes = 4096;
    let err = trace::parse_slice(noise_flood.as_bytes(), FormatArg::Cpy3ImportTime, lim_noise)
        .unwrap_err();
    assert_eq!(err.code, "E_BYTES");

    // 10,000-row orphan flood -> E_ORPHAN.
    let mut orphans = String::from(HEADER);
    for _ in 0..10_000 {
        orphans.push_str("import time: 1 | 1 |   orphan\n");
    }
    let err = trace::parse_slice(
        orphans.as_bytes(),
        FormatArg::Cpy3ImportTime,
        Limits::for_format(FormatArg::Cpy3ImportTime),
    )
    .unwrap_err();
    assert_eq!(err.code, "E_ORPHAN");
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

#[test]
fn seeded_deterministic_mutation_fuzzer_2000_iterations() {
    let seeds: &[&[u8]] = &[
        include_bytes!("data/a.trace"),
        include_bytes!("data/b.trace"),
        include_bytes!("data/cpy312_sysconfig.trace"),
        include_bytes!("data/cpy312_noisy.trace"),
        include_bytes!("data/cpy312_glued.trace"),
        include_bytes!("data/cpy312_interior_drop.trace"),
        b"import time: self [us] | cumulative | imported package\nimport time: 0 | 0 | root\n",
        b"import time: self [us] | cumulative | imported package\nimport time: cached | cached | sys\n",
    ];
    let valid_codes = [
        "E_HEADER",
        "E_EMPTY",
        "E_TRUNCATED",
        "E_BYTE",
        "E_ROW",
        "E_ORDER",
        "E_INDENT",
        "E_NAME",
        "E_ORPHAN",
        "E_CACHE_PARENT",
        "E_BYTES",
        "E_ROWS",
        "E_LINE",
        "E_NUMBER",
        "E_DEPTH",
        "E_NAME_SIZE",
        "E_OUTPUT",
    ];

    let base_trace = trace::parse(seeds[0]).expect("base seed");
    let mut rng = SplitMix64(0x2026_1230_0000_0200);

    for iter in 0..2_000 {
        let mut buf = seeds[rng.next_usize(seeds.len())].to_vec();
        let mutations = 1 + rng.next_usize(6);
        for _ in 0..mutations {
            match rng.next_usize(6) {
                0 if !buf.is_empty() => {
                    let pos = rng.next_usize(buf.len());
                    buf[pos] = (rng.next_u64() & 0xff) as u8;
                }
                1 if !buf.is_empty() => {
                    let pos = rng.next_usize(buf.len());
                    buf.remove(pos);
                }
                2 => {
                    let pos = rng.next_usize(buf.len() + 1);
                    let specials = [b'\n', b'\r', b'\0', b'|', b' ', b'0', b'9', b'-', 0xff];
                    buf.insert(pos, specials[rng.next_usize(specials.len())]);
                }
                3 if buf.len() > 2 => {
                    let cut = rng.next_usize(buf.len());
                    buf.truncate(cut);
                }
                4 => {
                    let snippets: &[&[u8]] = &[
                        b"import time: cached | cached | x\n",
                        b"INFO: noise\n",
                        b"WARN: partialimport time: 1 | 1 | y\n",
                        b"import time: 999999999999 | 999999999999 | z\n",
                        b"import time: 0 | 0 |   k\n",
                    ];
                    let snip = snippets[rng.next_usize(snippets.len())];
                    let pos = rng.next_usize(buf.len() + 1);
                    buf.splice(pos..pos, snip.iter().copied());
                }
                _ => {
                    let dup_len = buf.len().min(64);
                    let extra = buf[..dup_len].to_vec();
                    buf.extend_from_slice(&extra);
                }
            }
        }

        let fmt = match iter % 3 {
            0 => FormatArg::Cpy314Post,
            1 => FormatArg::Cpy3ImportTime,
            _ => FormatArg::Auto,
        };
        let lim = Limits::for_format(fmt);

        type FuzzOut = Result<[String; 7], (&'static str, usize)>;
        let run_once = |data: &[u8]| -> FuzzOut {
            let tr = trace::parse_slice(data, fmt, lim).map_err(|e| (e.code, e.line))?;
            let r = report::render(&tr, true, lim).map_err(|e| (e.code, e.line))?;
            let d = diff::compute(&base_trace, &tr, 0)
                .and_then(|dr| diff::render(&dr, &tr, true, lim))
                .map_err(|e| (e.code, e.line))?;
            let a = analyze::analyze(&tr, None)
                .and_then(|an| analyze::render(&an, true, lim))
                .map_err(|e| (e.code, e.line))?;
            let c = check::check(
                None,
                &tr,
                CheckConfig {
                    max_total_us: Some(500),
                    fail_on_duplicate: true,
                    ..CheckConfig::default()
                },
            )
            .and_then(|co| check::render(&co, true, lim))
            .map_err(|e| (e.code, e.line))?;
            let s = export::to_sarif(None, &tr, &SarifOptions::default(), lim)
                .map_err(|e| (e.code, e.line))?;
            let f = export::to_folded(&tr, 1, lim).map_err(|e| (e.code, e.line))?;
            let v =
                export::to_svg(&tr, &SvgOptions::default(), lim).map_err(|e| (e.code, e.line))?;
            Ok([r, d, a, c, s, f, v])
        };

        let first = panic::catch_unwind(AssertUnwindSafe(|| run_once(&buf)))
            .expect("fuzzer iteration panicked");
        let second = panic::catch_unwind(AssertUnwindSafe(|| run_once(&buf)))
            .expect("fuzzer repeat panicked");
        assert_eq!(
            first, second,
            "non-deterministic output on iteration {iter}"
        );
        if let Err((code, _)) = first {
            assert!(
                valid_codes.contains(&code),
                "unexpected error code {code} on iteration {iter}"
            );
        }
    }
}
