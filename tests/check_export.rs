#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_py-import-xray");
const HEADER: &str = "import time: self [us] | cumulative | imported package\n";
const A_TRACE: &[u8] = include_bytes!("data/a.trace");
const B_TRACE: &[u8] = include_bytes!("data/b.trace");
const SYSCONFIG: &[u8] = include_bytes!("data/cpy312_sysconfig.trace");
const NOISY: &[u8] = include_bytes!("data/cpy312_noisy.trace");

static NEXT_TMP: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64 {
            let n = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
            let p = base.join(format!("py-import-xray-chkexp-{tag}-{pid}-{n}"));
            if fs::DirBuilder::new().mode(0o700).create(&p).is_ok() {
                return Self { path: p };
            }
        }
        panic!("failed creating temp dir");
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_cmd(
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    cwd: Option<&Path>,
) -> (i32, Vec<u8>, Vec<u8>) {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", "")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd.spawn().expect("spawn binary");
    let held_stdin = if let Some(bytes) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(bytes).expect("write stdin");
        }
        None
    } else {
        child.stdin.take()
    };

    let start = Instant::now();
    while child.try_wait().expect("try_wait").is_none() {
        if start.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("command timed out with stdin open: {args:?}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(held_stdin);
    let out = child.wait_with_output().expect("wait child");
    (
        out.status.code().expect("exit code"),
        out.stdout,
        out.stderr,
    )
}

#[test]
fn check_single_paired_rules_usage_and_fail_closed_operands() {
    // --max-total-us pass (0) & fail (1, empty stderr).
    let (code, stdout, stderr) = run_cmd(&["check", "--max-total-us", "500"], Some(A_TRACE), None);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let text = String::from_utf8(stdout).expect("utf8");
    assert!(text.starts_with("py-import-xray-check/1 PASS\n"));

    let (code, stdout, stderr) = run_cmd(
        &["check", "--json", "--max-total-us", "100"],
        Some(A_TRACE),
        None,
    );
    assert_eq!(code, 1);
    assert!(stderr.is_empty());
    let json = String::from_utf8(stdout).expect("utf8");
    assert!(json.contains(r#""schema":"py-import-xray-check/1""#));
    assert!(json.contains(r#""passed":false,"status":"FAIL""#));
    assert!(json.contains(r#""rule":"max_total_us","observed":340,"limit":100"#));

    // Paired --max-regression-us (a -> b is +9000) without reading stdin (HoldOpen).
    let (code, stdout, stderr) = run_cmd(
        &[
            "check",
            "--json",
            "--base",
            "tests/data/a.trace",
            "--cand",
            "tests/data/b.trace",
            "--max-regression-us",
            "5000",
        ],
        None,
        None,
    );
    assert_eq!(code, 1);
    assert!(stderr.is_empty());
    let rjson = String::from_utf8(stdout).expect("utf8");
    assert!(rjson.contains(r#""regression_us":9000"#));
    assert!(rjson.contains(r#""rule":"max_regression_us""#));

    let (code, _, stderr) = run_cmd(
        &[
            "check",
            "--base",
            "tests/data/a.trace",
            "--cand",
            "tests/data/b.trace",
            "--max-regression-us",
            "9000",
        ],
        None,
        None,
    );
    assert_eq!(code, 0);
    assert!(stderr.is_empty());

    // --max-module-self-us and --fail-on-duplicate.
    let (code, stdout, stderr) = run_cmd(
        &[
            "check",
            "--json",
            "--max-module-self-us",
            "100",
            "--fail-on-duplicate",
        ],
        Some(A_TRACE),
        None,
    );
    assert_eq!(code, 1);
    assert!(stderr.is_empty());
    let mjson = String::from_utf8(stdout).expect("utf8");
    assert!(mjson.contains(r#""rule":"max_module_self_us","observed":145,"limit":100"#));
    assert!(mjson.contains(r#""rule":"fail_on_duplicate","observed":2,"limit":1"#));

    // noise_lines_skipped surfaced on noisy fixture.
    let (code, stdout, stderr) = run_cmd(
        &["check", "--json", "--max-total-us", "999999"],
        Some(NOISY),
        None,
    );
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let njson = String::from_utf8(stdout).expect("utf8");
    assert!(njson.contains(r#""noise_lines_skipped":2"#));

    // Usage errors exit 2 without reading stdin.
    for args in [
        &["check"][..],
        &["check", "--max-regression-us", "10"][..],
        &[
            "check",
            "--base",
            "tests/data/a.trace",
            "--max-total-us",
            "10",
        ][..],
        &[
            "check",
            "--base",
            "-",
            "--cand",
            "-",
            "--max-total-us",
            "10",
        ][..],
    ] {
        let (code, stdout, stderr) = run_cmd(args, None, None);
        assert_eq!(code, 2, "args {args:?}");
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"error E_USAGE line=0\n");
    }

    // Fail-closed FIFO, directory, and /dev/zero operands -> E_READ (exit 5).
    let dir = TempDir::new("check-op");
    let fifo = dir.path().join("pipe.fifo");
    let status = Command::new("/usr/bin/mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(status.success());

    for bad_path in [fifo.to_str().unwrap(), ".", "/dev/zero"] {
        let (code, stdout, stderr) = run_cmd(
            &[
                "check",
                "--base",
                bad_path,
                "--cand",
                "tests/data/b.trace",
                "--max-total-us",
                "10000",
            ],
            None,
            None,
        );
        assert_eq!(code, 5, "operand {bad_path}");
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"error E_READ line=0\n");
    }
}

#[test]
fn export_sarif_locations_artifact_uri_validation_and_paired_mode() {
    // Default SARIF emits logicalLocations ONLY (zero physicalLocation).
    let (code, stdout, stderr) = run_cmd(
        &["export", "--to", "sarif", "--max-total-us", "100"],
        Some(B_TRACE),
        None,
    );
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
    assert!(stderr.is_empty());
    let s1 = String::from_utf8(stdout).expect("utf8");
    assert!(s1.contains(r#""version":"2.1.0""#));
    assert!(s1.contains(
        r#""logicalLocations":[{"name":"_accel","fullyQualifiedName":"_accel","kind":"module"}]"#
    ));
    assert!(s1.contains(r#""ruleId":"XRAY001""#));
    assert!(s1.contains(r#""ruleId":"XRAY005""#));
    assert!(s1.contains(r#""traceLine":5"#));
    assert!(!s1.contains("physicalLocation"));

    // Valid relative --artifact-uri adds physicalLocation + region.startLine.
    let (code, stdout, stderr) = run_cmd(
        &[
            "export",
            "--to",
            "sarif",
            "--artifact-uri",
            "traces/run.trace",
        ],
        Some(B_TRACE),
        None,
    );
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let s2 = String::from_utf8(stdout).expect("utf8");
    assert!(s2.contains(
        r#""physicalLocation":{"artifactLocation":{"uri":"traces/run.trace"},"region":{"startLine":5}}"#
    ));

    // Invalid --artifact-uri values MUST exit 2 without reading stdin (including %, #, ?, scheme, .., leading /).
    let scheme_uri = concat!("file", "://x");
    for bad_uri in [
        "",
        "/abs",
        "../up",
        "a/../b",
        "a//b",
        "a/",
        scheme_uri,
        "http://example.invalid/a",
        "a b",
        "a%20b",
        "a#frag",
        "a?query=1",
        "a\\b",
    ] {
        let (code, stdout, stderr) = run_cmd(
            &["export", "--to", "sarif", "--artifact-uri", bad_uri],
            None,
            None,
        );
        assert_eq!(code, 2, "bad_uri={bad_uri:?}");
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"error E_USAGE line=0\n");
    }

    // Paired mode does NOT read stdin (HoldOpen), emits XRAY007 + candNoiseLinesSkipped.
    let (code, stdout, stderr) = run_cmd(
        &[
            "export",
            "--to",
            "sarif",
            "--base",
            "tests/data/cpy312_sysconfig.trace",
            "--cand",
            "tests/data/cpy312_noisy.trace",
        ],
        None,
        None,
    );
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let s_noisy = String::from_utf8(stdout).expect("utf8");
    assert!(s_noisy.contains(r#""baseNoiseLinesSkipped":0,"candNoiseLinesSkipped":2"#));

    let (code, stdout, stderr) = run_cmd(
        &[
            "export",
            "--to",
            "sarif",
            "--base",
            "tests/data/a.trace",
            "--cand",
            "tests/data/b.trace",
            "--max-regression-us",
            "5000",
        ],
        None,
        None,
    );
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let s_pair = String::from_utf8(stdout).expect("utf8");
    assert!(s_pair.contains(r#""ruleId":"XRAY007""#));

    // Paired SARIF rejects FIFO, directory, and /dev/zero with E_READ (exit 5).
    let dir = TempDir::new("sarif-op");
    let fifo = dir.path().join("pipe.fifo");
    let status = Command::new("/usr/bin/mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(status.success());
    for bad_path in [fifo.to_str().unwrap(), ".", "/dev/zero"] {
        let (code, stdout, stderr) = run_cmd(
            &[
                "export",
                "--to",
                "sarif",
                "--base",
                bad_path,
                "--cand",
                "tests/data/b.trace",
            ],
            None,
            None,
        );
        assert_eq!(code, 5, "sarif bad_path={bad_path}");
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"error E_READ line=0\n");
    }

    // Format-inapplicable flags fail closed with E_USAGE (exit 2).
    for bad_args in [
        &["export", "--to", "sarif", "--width", "800"][..],
        &["export", "--to", "svg", "--artifact-uri", "a.trace"][..],
        &["export", "--to", "flamegraph-folded", "--title", "x"][..],
    ] {
        let (code, _, stderr) = run_cmd(bad_args, None, None);
        assert_eq!(code, 2, "bad_args={bad_args:?}");
        assert_eq!(stderr, b"error E_USAGE line=0\n");
    }
}

#[test]
fn export_folded_exact_sums() {
    for (trace, expected_sum) in [(A_TRACE, 340_i64), (B_TRACE, 9340_i64)] {
        let (code, stdout, stderr) =
            run_cmd(&["export", "--to", "flamegraph-folded"], Some(trace), None);
        assert_eq!(code, 0);
        assert!(stderr.is_empty());
        let text = String::from_utf8(stdout).expect("utf8");
        let mut sum: i64 = 0;
        for line in text.lines() {
            let (_, w) = line.rsplit_once(' ').expect("space separator");
            sum += w.parse::<i64>().expect("weight");
        }
        assert_eq!(sum, expected_sum);
    }

    let (code, stdout, _) = run_cmd(
        &["export", "--to", "flamegraph-folded"],
        Some(A_TRACE),
        None,
    );
    assert_eq!(code, 0);
    let text = String::from_utf8(stdout).expect("utf8");
    assert!(text.contains("cli;cli.render;_accel 120\n"));
    assert!(text.contains("cli;cli.config;shared 40\n"));
    assert!(text.contains("report;_accel 25\n"));
}

#[test]
fn export_svg_ascii_escaping_zero_total_non_overlap_and_isolation() {
    // XML escaping on adversarial --title and pure printable ASCII output.
    let (code, stdout, stderr) = run_cmd(
        &[
            "export",
            "--to",
            "svg",
            "--title",
            r#"<script>&"test"'</script>"#,
        ],
        Some(NOISY),
        None,
    );
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
    assert!(stderr.is_empty());
    assert!(stdout
        .iter()
        .all(|&b| b == b'\n' || (0x20..=0x7e).contains(&b)));
    let svg = String::from_utf8(stdout.clone()).expect("utf8");
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    assert!(svg.trim_end().ends_with("</svg>"));
    assert!(svg.contains("&lt;script&gt;&amp;&quot;test&quot;&apos;&lt;/script&gt;"));
    assert!(!svg.contains("<script>"));
    assert!(!svg.contains("onload="));
    assert!(svg.contains("noise_lines_skipped=2"));

    // Repeatability check.
    let (code2, stdout2, _) = run_cmd(
        &[
            "export",
            "--to",
            "svg",
            "--title",
            r#"<script>&"test"'</script>"#,
        ],
        Some(NOISY),
        None,
    );
    assert_eq!(code2, 0);
    assert_eq!(stdout, stdout2);

    // Zero-total guard: cache-only trace AND all-zero timed trace MUST exit 0 without panic!
    let cache_only = format!("{HEADER}import time: cached | cached | sys\n");
    let (code, stdout, stderr) = run_cmd(
        &["export", "--to", "svg"],
        Some(cache_only.as_bytes()),
        None,
    );
    assert_eq!(
        code,
        0,
        "cache-only svg failed: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(stderr.is_empty());
    let co_svg = String::from_utf8(stdout).expect("utf8");
    assert!(co_svg.starts_with("<svg "));
    assert!(co_svg.trim_end().ends_with("</svg>"));
    assert!(co_svg.contains("total_self_us=0"));

    let all_zero = format!("{HEADER}import time: 0 | 0 |   child\nimport time: 0 | 0 | root\n");
    let (code, stdout, stderr) =
        run_cmd(&["export", "--to", "svg"], Some(all_zero.as_bytes()), None);
    assert_eq!(
        code,
        0,
        "all-zero svg failed: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(stderr.is_empty());
    let z_svg = String::from_utf8(stdout).expect("utf8");
    assert!(z_svg.starts_with("<svg "));
    assert!(z_svg.trim_end().ends_with("</svg>"));
    assert!(z_svg.contains("total_self_us=0"));

    // Negative-gap trace & sysconfig trace render valid non-overlapping pure-ASCII SVG.
    let neg_gap = format!(
        "{HEADER}\
import time: 50 | 50 |   child_a\n\
import time: 50 | 50 |   child_b\n\
import time: 10 | 20 | parent\n"
    );
    for input in [neg_gap.as_bytes(), SYSCONFIG] {
        let (code, stdout, stderr) = run_cmd(&["export", "--to", "svg"], Some(input), None);
        assert_eq!(code, 0);
        assert!(stderr.is_empty());
        assert!(stdout
            .iter()
            .all(|&b| b == b'\n' || (0x20..=0x7e).contains(&b)));
        let s = String::from_utf8(stdout).expect("utf8");
        assert!(s.starts_with("<svg ") && s.trim_end().ends_with("</svg>"));
    }

    // Invalid width exits 2 without reading stdin.
    let (code, stdout, stderr) = run_cmd(&["export", "--to", "svg", "--width", "100"], None, None);
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert_eq!(stderr, b"error E_USAGE line=0\n");

    // Isolation check in clean directory.
    let iso = TempDir::new("iso");
    let sentinel = iso.path().join("shared.py");
    fs::write(&sentinel, b"inert sentinel\n").expect("write sentinel");
    let (code, _, stderr) = run_cmd(&["export", "--to", "svg"], Some(A_TRACE), Some(iso.path()));
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    assert_eq!(fs::read(&sentinel).expect("read"), b"inert sentinel\n");
    assert_eq!(fs::read_dir(iso.path()).unwrap().count(), 1);
}
