#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, DirBuilderExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_py-import-xray");
const HEADER: &str = "import time: self [us] | cumulative | imported package\n";
const A_TRACE: &[u8] = include_bytes!("data/a.trace");
const B_TRACE: &[u8] = include_bytes!("data/b.trace");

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
            let p = base.join(format!("py-import-xray-diff-{tag}-{pid}-{n}"));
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

fn run_with_timeout(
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
            panic!("diff command timed out: {args:?}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(held_stdin);
    let out = child.wait_with_output().expect("wait_with_output");
    (
        out.status.code().expect("exit code"),
        out.stdout,
        out.stderr,
    )
}

#[test]
fn diff_a_vs_b_exact_numbers() {
    let (code, stdout, stderr) = run_with_timeout(
        &["diff", "--json", "tests/data/a.trace", "tests/data/b.trace"],
        None,
        None,
    );
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
    assert!(stderr.is_empty());
    let json = String::from_utf8(stdout).expect("utf8");
    assert!(json.contains(r#""schema":"py-import-xray-diff/1""#));
    assert!(json.contains(r#""delta_self_sum_us":9000"#));
    assert!(json.contains(r#""delta_root_inclusive_sum_us":9000"#));
    assert!(json.contains(r#""new_transitive_count":0"#));
    assert!(json.contains(r#""depth_shift_count":0"#));
    assert!(json.contains(r#""base_noise_lines_skipped":0"#));
    assert!(json.contains(r#""cand_noise_lines_skipped":0"#));
    assert!(json.contains(r#""name":"_accel","status":"changed","base_timed":2,"cand_timed":2,"base_cached":0,"cand_cached":0,"base_self_us":145,"cand_self_us":9145,"delta_self_us":9000,"base_max_inclusive_us":120,"cand_max_inclusive_us":9120,"delta_max_inclusive_us":9000"#));
    assert!(json.contains(r#""name":"cli","status":"changed","base_timed":1,"cand_timed":1,"base_cached":0,"cand_cached":0,"base_self_us":50,"cand_self_us":50,"delta_self_us":0,"base_max_inclusive_us":300,"cand_max_inclusive_us":9300,"delta_max_inclusive_us":9000"#));
    assert!(json.contains(r#""name":"cli.render","status":"changed","base_timed":1,"cand_timed":1,"base_cached":0,"cand_cached":0,"base_self_us":30,"cand_self_us":30,"delta_self_us":0,"base_max_inclusive_us":150,"cand_max_inclusive_us":9150,"delta_max_inclusive_us":9000"#));

    let (tcode, tstdout, tstderr) = run_with_timeout(
        &["diff", "tests/data/a.trace", "tests/data/b.trace"],
        None,
        None,
    );
    assert_eq!(tcode, 0);
    assert!(tstderr.is_empty());
    let text = String::from_utf8(tstdout).expect("utf8");
    assert!(text.starts_with("py-import-xray-diff/1 us\n"));
    assert!(text.contains("delta_self_sum_us=9000"));
    assert!(text.contains("changed 9000 9000 145 9145 0 _accel\n"));
}

#[test]
fn diff_transitive_roots_removed_depth_shifts_and_filter() {
    let dir = TempDir::new("synthetic");
    let base_path = dir.path().join("base.trace");
    let cand_path = dir.path().join("cand.trace");

    let base_trace = format!(
        "{HEADER}\
import time: 10 | 10 |   old_leaf\n\
import time: 20 | 20 |   shifted_down\n\
import time: 30 | 60 | app\n\
import time: 15 | 15 |     shifted_up\n\
import time: 10 | 25 |   mid\n\
import time: 5 | 30 | other\n"
    );
    let cand_trace = format!(
        "{HEADER}\
import time: 40 | 40 |     new_trans\n\
import time: 20 | 20 |     shifted_down\n\
import time: 10 | 70 |   sub\n\
import time: 30 | 100 | app\n\
import time: 15 | 15 | shifted_up\n\
import time: 50 | 50 | new_root\n"
    );
    fs::write(&base_path, base_trace.as_bytes()).expect("write base");
    fs::write(&cand_path, cand_trace.as_bytes()).expect("write cand");

    let b_str = base_path.to_str().unwrap();
    let c_str = cand_path.to_str().unwrap();
    let (code, stdout, stderr) = run_with_timeout(&["diff", "--json", b_str, c_str], None, None);
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
    assert!(stderr.is_empty());
    let json = String::from_utf8(stdout).expect("utf8");
    assert!(json.contains(r#""new_transitive_count":2"#)); // new_trans and sub
    assert!(json.contains(r#""new_root_count":1"#)); // new_root
    assert!(json.contains(r#""removed_count":3"#)); // old_leaf, mid, other
    assert!(json.contains(r#""depth_shift_count":2"#)); // shifted_up (-2), shifted_down (+1)
    assert!(json.contains(
        r#"{"name":"new_trans","self_us":40,"max_inclusive_us":40,"parent_chain":["app","sub","new_trans"]}"#
    ));
    assert!(json.contains(r#"{"name":"new_root","self_us":50,"max_inclusive_us":50}"#));
    assert!(json.contains(r#"{"name":"old_leaf","base_self_us":10,"base_max_inclusive_us":10}"#));
    assert!(json.contains(
        r#"{"name":"shifted_up","base_min_depth":2,"cand_min_depth":0,"depth_shift":-2,"base_parent":"mid","cand_parent":null}"#
    ));
    assert!(json.contains(
        r#"{"name":"shifted_down","base_min_depth":1,"cand_min_depth":2,"depth_shift":1,"base_parent":"app","cand_parent":"sub"}"#
    ));

    // --min-delta-us 45 keeps modules with |delta_self| >= 45 or |delta_max_inclusive| >= 45
    // while keeping summary totals unfiltered.
    let (fcode, fstdout, fstderr) = run_with_timeout(
        &["diff", "--json", "--min-delta-us", "45", b_str, c_str],
        None,
        None,
    );
    assert_eq!(fcode, 0);
    assert!(fstderr.is_empty());
    let fjson = String::from_utf8(fstdout).expect("utf8");
    assert!(fjson.contains(r#""name":"new_root""#));
    assert!(fjson.contains(r#""name":"sub""#)); // delta_max_inclusive = 70
    assert!(!fjson.contains(r#""name":"old_leaf","status":"removed""#));
    assert!(fjson.contains(r#""removed_count":3"#));
}

#[test]
fn diff_stdin_operands_and_noisy_counts() {
    // base from stdin, cand from file
    let (code, stdout, stderr) = run_with_timeout(
        &["diff", "--json", "-", "tests/data/b.trace"],
        Some(A_TRACE),
        None,
    );
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let j1 = String::from_utf8(stdout).expect("utf8");
    assert!(j1.contains(r#""delta_self_sum_us":9000"#));

    // base from file, cand from stdin
    let (code, stdout, stderr) = run_with_timeout(
        &["diff", "--json", "tests/data/a.trace", "-"],
        Some(B_TRACE),
        None,
    );
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let j2 = String::from_utf8(stdout).expect("utf8");
    assert_eq!(j1, j2);

    // diff - - -> E_USAGE without reading stdin
    let (code, stdout, stderr) = run_with_timeout(&["diff", "-", "-"], None, None);
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert_eq!(stderr, b"error E_USAGE line=0\n");

    // Noisy CPython 3.12 trace diff reports exact cand_noise_lines_skipped
    let (code, stdout, stderr) = run_with_timeout(
        &[
            "diff",
            "--json",
            "tests/data/cpy312_sysconfig.trace",
            "tests/data/cpy312_noisy.trace",
        ],
        None,
        None,
    );
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let jnoisy = String::from_utf8(stdout).expect("utf8");
    assert!(jnoisy.contains(r#""base_noise_lines_skipped":0"#));
    assert!(jnoisy.contains(r#""cand_noise_lines_skipped":2"#));
    assert!(jnoisy.contains(r#""delta_self_sum_us":0"#));
}

#[test]
fn diff_fail_closed_file_operands_and_isolation() {
    let dir = TempDir::new("operands");
    let fifo = dir.path().join("pipe.fifo");
    let status = Command::new("/usr/bin/mkfifo")
        .arg(&fifo)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");

    let regular = dir.path().join("a.trace");
    fs::write(&regular, A_TRACE).expect("write regular");

    let link_reg = dir.path().join("link_reg.trace");
    symlink(&regular, &link_reg).expect("symlink regular");

    let link_fifo = dir.path().join("link_fifo.trace");
    symlink(&fifo, &link_fifo).expect("symlink fifo");

    let link_dir = dir.path().join("link_dir");
    symlink(dir.path(), &link_dir).expect("symlink dir");

    // FIFO operand MUST fail closed with E_READ (exit 5) without blocking.
    let (code, stdout, stderr) = run_with_timeout(
        &["diff", fifo.to_str().unwrap(), regular.to_str().unwrap()],
        None,
        None,
    );
    assert_eq!(code, 5);
    assert!(stdout.is_empty());
    assert_eq!(stderr, b"error E_READ line=0\n");

    // Directory operand -> E_READ (exit 5).
    let (code, _, stderr) = run_with_timeout(&["diff", ".", regular.to_str().unwrap()], None, None);
    assert_eq!(code, 5);
    assert_eq!(stderr, b"error E_READ line=0\n");

    // /dev/zero -> E_READ (exit 5).
    let (code, _, stderr) = run_with_timeout(
        &["diff", "/dev/zero", regular.to_str().unwrap()],
        None,
        None,
    );
    assert_eq!(code, 5);
    assert_eq!(stderr, b"error E_READ line=0\n");

    // Symlink to regular file -> exit 0.
    let (code, _, stderr) = run_with_timeout(
        &[
            "diff",
            "--json",
            link_reg.to_str().unwrap(),
            regular.to_str().unwrap(),
        ],
        None,
        None,
    );
    assert_eq!(code, 0);
    assert!(stderr.is_empty());

    // Symlink to FIFO -> E_READ (exit 5) without blocking.
    let (code, _, stderr) = run_with_timeout(
        &[
            "diff",
            link_fifo.to_str().unwrap(),
            regular.to_str().unwrap(),
        ],
        None,
        None,
    );
    assert_eq!(code, 5);
    assert_eq!(stderr, b"error E_READ line=0\n");

    // Symlink to directory -> E_READ (exit 5).
    let (code, _, stderr) = run_with_timeout(
        &[
            "diff",
            link_dir.to_str().unwrap(),
            regular.to_str().unwrap(),
        ],
        None,
        None,
    );
    assert_eq!(code, 5);
    assert_eq!(stderr, b"error E_READ line=0\n");

    // Isolated directory snapshot confirms zero filesystem mutations and zero module resolution.
    let iso = TempDir::new("iso");
    let sentinel = iso.path().join("shared.py");
    fs::write(&sentinel, b"inert sentinel\n").expect("write sentinel");
    let trace_a = iso.path().join("a.trace");
    let trace_b = iso.path().join("b.trace");
    fs::write(&trace_a, A_TRACE).expect("write trace_a");
    fs::write(&trace_b, B_TRACE).expect("write trace_b");

    let snap = |p: &Path| -> Vec<(std::ffi::OsString, Vec<u8>)> {
        let mut entries: Vec<_> = fs::read_dir(p)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (e.file_name(), fs::read(e.path()).unwrap())
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    };
    let before = snap(iso.path());
    let (code, _, stderr) = run_with_timeout(
        &["diff", "--json", "a.trace", "b.trace"],
        None,
        Some(iso.path()),
    );
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    assert_eq!(snap(iso.path()), before);
}
