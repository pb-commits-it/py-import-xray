#![forbid(unsafe_code)]

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_py-import-xray");
const HEADER: &str = "import time: self [us] | cumulative | imported package\n";
const SYSCONFIG: &[u8] = include_bytes!("data/cpy312_sysconfig.trace");
const NOISY: &[u8] = include_bytes!("data/cpy312_noisy.trace");
const GLUED: &[u8] = include_bytes!("data/cpy312_glued.trace");
const INTERIOR_DROP: &[u8] = include_bytes!("data/cpy312_interior_drop.trace");
const A_TRACE: &[u8] = include_bytes!("data/a.trace");
const A_TXT: &[u8] = include_bytes!("data/a.txt");
const A_JSON: &[u8] = include_bytes!("data/a.json");

fn run_pipe(args: &[&str], input: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", "")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn binary");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input).expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait child");
    (
        out.status.code().expect("exit code"),
        out.stdout,
        out.stderr,
    )
}

fn run_hold_open(args: &[&str]) -> (i32, Vec<u8>, Vec<u8>) {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", "")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn binary");
    let _held = child.stdin.take();
    let start = Instant::now();
    while child.try_wait().expect("try_wait").is_none() {
        if start.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("args {args:?} waited with stdin open");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let out = child.wait_with_output().expect("wait child");
    (
        out.status.code().expect("exit code"),
        out.stdout,
        out.stderr,
    )
}

#[test]
fn cpy312_sysconfig_dialects() {
    // Default cpy314-post rejects hyphenated module name on line 36.
    let (code, stdout, stderr) = run_pipe(&["report"], SYSCONFIG);
    assert_eq!(code, 3);
    assert!(stdout.is_empty());
    assert_eq!(stderr, b"error E_NAME line=36\n");

    // Explicit cpy3-importtime and auto both accept it and emit cpy3-importtime/1.
    for fmt in ["cpy3-importtime", "auto"] {
        let (code, stdout, stderr) = run_pipe(&["report", "--format", fmt], SYSCONFIG);
        assert_eq!(
            code,
            0,
            "format {fmt} stderr={}",
            String::from_utf8_lossy(&stderr)
        );
        assert!(stderr.is_empty());
        let text = String::from_utf8(stdout).expect("utf8");
        assert!(text.starts_with("py-import-xray/1 cpy3-importtime/1 us\n"));
        assert!(text.contains("noise_lines_skipped=0\n"));
        assert!(text.contains("_sysconfigdata__x86_64-linux-gnu"));

        let (jcode, jstdout, jstderr) = run_pipe(&["report", "--json", "--format", fmt], SYSCONFIG);
        assert_eq!(jcode, 0);
        assert!(jstderr.is_empty());
        let jtext = String::from_utf8(jstdout).expect("utf8");
        assert!(jtext.contains(r#""dialect":"cpy3-importtime/1""#));
        assert!(jtext.contains(r#""noise_lines_skipped":0"#));
        assert!(jtext.contains(r#""name":"_sysconfigdata__x86_64-linux-gnu""#));
    }
}

#[test]
fn cpy312_noisy_fixture() {
    // Default cpy314-post fails at deterministic line 28.
    let (code, stdout, stderr) = run_pipe(&["report"], NOISY);
    assert_eq!(code, 3);
    assert!(stdout.is_empty());
    assert_eq!(stderr, b"error E_ROW line=28\n");

    for fmt in ["cpy3-importtime", "auto"] {
        let (code, stdout, stderr) = run_pipe(&["report", "--format", fmt], NOISY);
        assert_eq!(code, 0);
        assert!(stderr.is_empty());
        let text = String::from_utf8(stdout).expect("utf8");
        assert!(text.starts_with("py-import-xray/1 cpy3-importtime/1 us\n"));
        assert!(text.contains("noise_lines_skipped=2\n"));
        assert!(text.contains("_sysconfigdata__x86_64-linux-gnu"));

        let (jcode, jstdout, jstderr) = run_pipe(&["report", "--json", "--format", fmt], NOISY);
        assert_eq!(jcode, 0);
        assert!(jstderr.is_empty());
        let jtext = String::from_utf8(jstdout).expect("utf8");
        assert!(jtext.contains(r#""noise_lines_skipped":2"#));
    }
}

#[test]
fn cpy312_glued_fails_closed() {
    for fmt in ["cpy3-importtime", "auto", "cpy314-post"] {
        let (code, stdout, stderr) = run_pipe(&["report", "--format", fmt], GLUED);
        assert_eq!(code, 3, "format {fmt} should fail closed on glued row");
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"error E_ROW line=30\n");
    }
}

#[test]
fn cpy312_interior_drop_parses_with_positive_gap() {
    let (code, stdout, stderr) =
        run_pipe(&["report", "--format", "cpy3-importtime"], INTERIOR_DROP);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let text = String::from_utf8(stdout).expect("utf8");
    assert!(text.contains("gap_rows="));
    // Omitting _functools (20 us) leaves functools with a positive gap (+19 us).
    assert!(text.contains("timed 226 1025 19     functools\n"));
}

#[test]
fn crlf_and_noise_byte_policies() {
    let crlf = format!(
        "INFO: banner\twith tab\r\n{}\r\nimport time: 10 | 10 | pkg-a\r\n",
        HEADER.trim_end()
    );
    let (code, stdout, stderr) =
        run_pipe(&["report", "--format", "cpy3-importtime"], crlf.as_bytes());
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let text = String::from_utf8(stdout).expect("utf8");
    assert!(text.contains("noise_lines_skipped=1\n"));
    assert!(text.contains("pkg-a"));

    // Bare CR in noise line fails with E_BYTE.
    let bare_cr_noise = format!("progress\r50%\n{HEADER}import time: 1 | 1 | a\n");
    let (code, _, stderr) = run_pipe(
        &["report", "--format", "cpy3-importtime"],
        bare_cr_noise.as_bytes(),
    );
    assert_eq!(code, 3);
    assert_eq!(stderr, b"error E_BYTE line=1\n");

    // NUL byte in noise line fails with E_BYTE.
    let mut nul_noise = b"log\0line\n".to_vec();
    nul_noise.extend_from_slice(HEADER.as_bytes());
    nul_noise.extend_from_slice(b"import time: 1 | 1 | a\n");
    let (code, _, stderr) = run_pipe(&["report", "--format", "cpy3-importtime"], &nul_noise);
    assert_eq!(code, 3);
    assert_eq!(stderr, b"error E_BYTE line=1\n");

    // Invalid UTF-8 in noise line fails with E_BYTE.
    let mut bad_utf8_noise = b"log \xff line\n".to_vec();
    bad_utf8_noise.extend_from_slice(HEADER.as_bytes());
    bad_utf8_noise.extend_from_slice(b"import time: 1 | 1 | a\n");
    let (code, _, stderr) = run_pipe(&["report", "--format", "cpy3-importtime"], &bad_utf8_noise);
    assert_eq!(code, 3);
    assert_eq!(stderr, b"error E_BYTE line=1\n");

    // PEP 3131 non-ASCII module name rejected with E_BYTE.
    let mut non_ascii_mod = HEADER.as_bytes().to_vec();
    non_ascii_mod.extend_from_slice("import time: 1 | 1 | caf\u{00e9}\n".as_bytes());
    let (code, _, stderr) = run_pipe(&["report", "--format", "cpy3-importtime"], &non_ascii_mod);
    assert_eq!(code, 3);
    assert_eq!(stderr, b"error E_BYTE line=2\n");
}

#[test]
fn cached_and_auto_strict_v1_fidelity() {
    // cpy3-importtime rejects cached | cached as E_ROW.
    let cached = format!("{HEADER}import time: cached | cached | sys\n");
    let (code, _, stderr) = run_pipe(
        &["report", "--format", "cpy3-importtime"],
        cached.as_bytes(),
    );
    assert_eq!(code, 3);
    assert_eq!(stderr, b"error E_ROW line=2\n");

    // auto on frozen a.trace matches a.txt and a.json byte-for-byte.
    let (code, stdout, stderr) = run_pipe(&["report", "--format", "auto"], A_TRACE);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    assert_eq!(stdout, A_TXT);

    let (jcode, jstdout, jstderr) = run_pipe(&["report", "--json", "--format", "auto"], A_TRACE);
    assert_eq!(jcode, 0);
    assert!(jstderr.is_empty());
    assert_eq!(jstdout, A_JSON);

    // auto MUST reject cached trace violating v0.1 depth (> 32).
    let mut deep_cached = HEADER.to_owned();
    deep_cached.push_str("import time: cached | cached | sys\n");
    for d in (0..=33).rev() {
        deep_cached.push_str(&format!(
            "import time: 1 | {} | {}m\n",
            34 - d,
            "  ".repeat(d)
        ));
    }
    let (code, _, stderr) = run_pipe(&["report", "--format", "auto"], deep_cached.as_bytes());
    assert_eq!(code, 4);
    assert_eq!(stderr, b"error E_DEPTH line=3\n");

    // auto MUST reject cached trace violating v0.1 name size (> 128).
    let long_name_cached = format!(
        "{HEADER}import time: cached | cached | sys\nimport time: 1 | 1 | {}\n",
        "a".repeat(129)
    );
    let (code, _, stderr) = run_pipe(&["report", "--format", "auto"], long_name_cached.as_bytes());
    assert_eq!(code, 4);
    assert_eq!(stderr, b"error E_NAME_SIZE line=3\n");

    // auto MUST reject cached trace violating v0.1 line length (> 512).
    let long_line_cached = format!(
        "{HEADER}import time: cached | cached | sys\nimport time:{} 1 | 1 | a\n",
        " ".repeat(491)
    );
    let (code, _, stderr) = run_pipe(&["report", "--format", "auto"], long_line_cached.as_bytes());
    assert_eq!(code, 4);
    assert_eq!(stderr, b"error E_LINE line=3\n");

    // auto MUST reject cached trace violating v0.1 row count (> 2048).
    let mut many_rows_cached = HEADER.to_owned();
    many_rows_cached.push_str("import time: cached | cached | sys\n");
    for _ in 0..2048 {
        many_rows_cached.push_str("import time: 1 | 1 | a\n");
    }
    let (code, _, stderr) = run_pipe(&["report", "--format", "auto"], many_rows_cached.as_bytes());
    assert_eq!(code, 4);
    assert_eq!(stderr, b"error E_ROWS line=2050\n");

    // auto MUST reject cached trace violating v0.1 byte limit (> 262144).
    let mut big_bytes_cached = HEADER.to_owned();
    big_bytes_cached.push_str("import time: cached | cached | sys\n");
    let pad_row = format!("import time:{} 1 | 1 | a\n", " ".repeat(480));
    while big_bytes_cached.len() <= 262_144 {
        big_bytes_cached.push_str(&pad_row);
    }
    let (code, _, stderr) = run_pipe(&["report", "--format", "auto"], big_bytes_cached.as_bytes());
    assert_eq!(code, 4);
    assert_eq!(stderr, b"error E_BYTES line=0\n");
}

#[test]
fn repeated_header_bad_names_and_help_forms() {
    let dup_hdr = format!("{HEADER}import time: 1 | 1 | a\n{HEADER}");
    let (code, _, stderr) = run_pipe(
        &["report", "--format", "cpy3-importtime"],
        dup_hdr.as_bytes(),
    );
    assert_eq!(code, 3);
    assert_eq!(stderr, b"error E_HEADER line=3\n");

    let bad_path = format!("{HEADER}import time: 1 | 1 | ../x\n");
    let (code, _, stderr) = run_pipe(
        &["report", "--format", "cpy3-importtime"],
        bad_path.as_bytes(),
    );
    assert_eq!(code, 3);
    assert_eq!(stderr, b"error E_NAME line=2\n");

    // Frozen --help stays exact.
    let (code, stdout, stderr) = run_hold_open(&["--help"]);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    assert_eq!(stdout, b"usage: py-import-xray report [--json] < trace\n");

    // Extended help forms exit 0 without reading stdin.
    for args in [
        &["-h"][..],
        &["help"][..],
        &["help", "report"][..],
        &["report", "--help"][..],
        &["report", "-h"][..],
    ] {
        let (code, stdout, stderr) = run_hold_open(args);
        assert_eq!(code, 0, "help args {args:?} failed");
        assert!(stderr.is_empty());
        let text = String::from_utf8(stdout).expect("utf8");
        assert!(text.contains("cpy3-importtime"));
        assert!(text.contains("cannot establish cause"));
    }

    // Invalid format / duplicate flags exit 2 without reading stdin.
    for args in [
        &["report", "--format"][..],
        &["report", "--format", "unknown"][..],
        &["report", "--format", "auto", "--format", "auto"][..],
        &["help", "unknown"][..],
    ] {
        let (code, stdout, stderr) = run_hold_open(args);
        assert_eq!(code, 2, "invalid args {args:?}");
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"error E_USAGE line=0\n");
    }
}
