#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_py-import-xray");
const HEADER: &str = "import time: self [us] | cumulative | imported package\n";
const B_TRACE: &[u8] = include_bytes!("data/b.trace");
const SYSCONFIG: &[u8] = include_bytes!("data/cpy312_sysconfig.trace");
const NOISY: &[u8] = include_bytes!("data/cpy312_noisy.trace");
const INTERIOR_DROP: &[u8] = include_bytes!("data/cpy312_interior_drop.trace");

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
            let p = base.join(format!("py-import-xray-analyze-{tag}-{pid}-{n}"));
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

fn run_pipe(args: &[&str], input: &[u8], cwd: Option<&Path>) -> (i32, Vec<u8>, Vec<u8>) {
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

#[test]
fn analyze_b_trace_chain_packages_and_duplicates() {
    let (code, stdout, stderr) = run_pipe(&["analyze", "--json"], B_TRACE, None);
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
    assert!(stderr.is_empty());
    let json = String::from_utf8(stdout).expect("utf8");
    assert!(json.contains(r#""schema":"py-import-xray-analyze/1""#));
    assert!(json.contains(r#""dialect":"cpy314-post/1""#));
    assert!(json.contains(r#""critical_path":null"#));
    assert!(json.contains(r#""noise_lines_skipped":0"#));
    assert!(json.contains(r#""heaviest_chain":{"basis":"max_inclusive_descent","chain_root_inclusive_us":9300,"chain_self_sum_us":9200,"nodes":[{"id":6,"depth":0,"name":"cli","self_us":50,"inclusive_us":9300,"share_bps":10000},{"id":5,"depth":1,"name":"cli.render","self_us":30,"inclusive_us":9150,"share_bps":9838},{"id":4,"depth":2,"name":"_accel","self_us":9120,"inclusive_us":9120,"share_bps":9806}]}"#));
    // Package rollups partition 9340 exactly: 9145 + 140 + 40 + 15 = 9340.
    assert!(json.contains(r#"{"package":"_accel","module_count":1,"timed":2,"cached":0,"self_sum_us":9145,"max_inclusive_us":9120,"self_share_bps":9791}"#));
    assert!(json.contains(r#"{"package":"cli","module_count":3,"timed":3,"cached":0,"self_sum_us":140,"max_inclusive_us":9300,"self_share_bps":149}"#));
    assert!(json.contains(r#"{"package":"shared","module_count":1,"timed":1,"cached":1,"self_sum_us":40,"max_inclusive_us":40,"self_share_bps":42}"#));
    assert!(json.contains(r#"{"package":"report","module_count":1,"timed":1,"cached":0,"self_sum_us":15,"max_inclusive_us":40,"self_share_bps":16}"#));
    assert!(json.contains(r#"{"severity":"warning","kind":"duplicate_timed_import","name":"_accel","event_id":4,"line":5,"event_ids":[4,7],"count":2,"self_sum_us":9145}"#));

    // Text output retains critical_path=unknown and single-threaded sequential note.
    let (tcode, tstdout, tstderr) = run_pipe(&["analyze"], B_TRACE, None);
    assert_eq!(tcode, 0);
    assert!(tstderr.is_empty());
    let text = String::from_utf8(tstdout).expect("utf8");
    assert!(text.starts_with("py-import-xray-analyze/1 cpy314-post/1 us\n"));
    assert!(text.contains("critical_path=unknown\n"));
    assert!(text.contains("single-threaded imports execute sequentially"));
    assert!(text.contains("Observations cannot establish cause, wall time, or savings."));

    // --top 2 truncates packages list to 2 entries.
    let (top_code, top_out, top_err) =
        run_pipe(&["analyze", "--json", "--top", "2"], B_TRACE, None);
    assert_eq!(top_code, 0);
    assert!(top_err.is_empty());
    let top_json = String::from_utf8(top_out).expect("utf8");
    assert!(top_json.contains(r#""package":"_accel""#));
    assert!(top_json.contains(r#""package":"cli""#));
    assert!(!top_json.contains(r#""package":"shared""#));
    assert!(!top_json.contains(r#""package":"report""#));

    // --top 0 -> E_USAGE
    let (bad_code, _, bad_err) = run_pipe(&["analyze", "--top", "0"], b"", None);
    assert_eq!(bad_code, 2);
    assert_eq!(bad_err, b"error E_USAGE line=0\n");
}

#[test]
fn analyze_cpy312_accounting_and_noise() {
    // Real CPython 3.12.3 sysconfig trace emits ZERO accounting_violation false positives.
    let (code, stdout, stderr) = run_pipe(&["analyze", "--json"], SYSCONFIG, None);
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
    assert!(stderr.is_empty());
    let json = String::from_utf8(stdout).expect("utf8");
    assert!(json.contains(r#""dialect":"cpy3-importtime/1""#));
    assert!(json.contains(r#""noise_lines_skipped":0"#));
    assert!(!json.contains("accounting_violation"));

    // Interior drop (< 100 us omitted row) MUST trigger exact accounting_violation on functools.
    let (dcode, dstdout, dstderr) = run_pipe(&["analyze", "--json"], INTERIOR_DROP, None);
    assert_eq!(dcode, 0);
    assert!(dstderr.is_empty());
    let djson = String::from_utf8(dstdout).expect("utf8");
    assert!(djson.contains(r#""kind":"accounting_violation","name":"functools""#));
    assert!(djson.contains(r#""gap_us":19,"direct_timed_children":2"#));

    // Noisy fixture reports noise_lines_skipped=2 in both text and JSON.
    let (ncode, nstdout, nstderr) = run_pipe(&["analyze", "--json"], NOISY, None);
    assert_eq!(ncode, 0);
    assert!(nstderr.is_empty());
    let njson = String::from_utf8(nstdout).expect("utf8");
    assert!(njson.contains(r#""noise_lines_skipped":2"#));

    let (ntcode, ntstdout, ntstderr) = run_pipe(&["analyze"], NOISY, None);
    assert_eq!(ntcode, 0);
    assert!(ntstderr.is_empty());
    let ntext = String::from_utf8(ntstdout).expect("utf8");
    assert!(ntext.contains("noise_lines_skipped=2\n"));
}

#[test]
fn analyze_circular_vs_reimport_unclamped_bps_gaps_depth_and_cache_only() {
    // Circular import: cached 'a' inside timed 'a' via 'x' -> ZERO reimport_after_cache!
    let circular = format!(
        "{HEADER}\
import time: cached | cached |     a\n\
import time: 10 | 10 |   x\n\
import time: 5 | 15 | a\n"
    );
    let (code, stdout, stderr) = run_pipe(&["analyze", "--json"], circular.as_bytes(), None);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let cjson = String::from_utf8(stdout).expect("utf8");
    assert!(!cjson.contains("reimport_after_cache"));

    // Genuine reimport_after_cache: cached 'a' outside timed 'a' subtree with cached.id < timed.id.
    let reimport = format!(
        "{HEADER}\
import time: cached | cached | a\n\
import time: 10 | 10 | a\n"
    );
    let (code, stdout, stderr) = run_pipe(&["analyze", "--json"], reimport.as_bytes(), None);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let rjson = String::from_utf8(stdout).expect("utf8");
    assert!(rjson.contains(r#""kind":"reimport_after_cache","name":"a","event_id":2,"line":3"#));

    // Unclamped share_bps > 10_000 when child inclusive > parent inclusive.
    let unclamped = format!(
        "{HEADER}\
import time: 5 | 5 |   c\n\
import time: 1 | 1 | p\n"
    );
    let (code, stdout, stderr) = run_pipe(
        &["analyze", "--json", "--format", "cpy314-post"],
        unclamped.as_bytes(),
        None,
    );
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let ujson = String::from_utf8(stdout).expect("utf8");
    assert!(ujson.contains(r#""name":"c","self_us":5,"inclusive_us":5,"share_bps":50000"#));

    // cpy314-post unattributed_gap (gap >= 100 and gap <= -100).
    let gaps = format!(
        "{HEADER}\
import time: 10 | 130 | pos_gap\n\
import time: 200 | 200 |   heavy_child\n\
import time: 10 | 60 | neg_gap\n"
    );
    let (code, stdout, stderr) = run_pipe(
        &["analyze", "--json", "--format", "cpy314-post"],
        gaps.as_bytes(),
        None,
    );
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let gjson = String::from_utf8(stdout).expect("utf8");
    assert!(gjson.contains(r#""kind":"unattributed_gap","name":"pos_gap""#));
    assert!(gjson.contains(r#""gap_us":120"#));
    assert!(gjson.contains(r#""kind":"unattributed_gap","name":"neg_gap""#));
    assert!(gjson.contains(r#""gap_us":-150"#));

    // excessive_depth at depth 18.
    let mut deep = HEADER.to_owned();
    for d in (0..=18).rev() {
        deep.push_str(&format!(
            "import time: 1 | {} | {}m{d}\n",
            19 - d,
            "  ".repeat(d)
        ));
    }
    let (code, stdout, stderr) = run_pipe(&["analyze", "--json"], deep.as_bytes(), None);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let djson = String::from_utf8(stdout).expect("utf8");
    assert!(djson.contains(r#""severity":"info","kind":"excessive_depth","name":"m18""#));
    assert!(djson.contains(r#""depth":18"#));

    // Cache-only trace emits empty heaviest_chain and null totals.
    let cache_only = format!("{HEADER}import time: cached | cached | sys\n");
    let (code, stdout, stderr) = run_pipe(&["analyze", "--json"], cache_only.as_bytes(), None);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let cojson = String::from_utf8(stdout).expect("utf8");
    assert!(cojson.contains(r#""heaviest_chain":{"basis":"max_inclusive_descent","chain_root_inclusive_us":null,"chain_self_sum_us":null,"nodes":[]}"#));
}

#[test]
fn analyze_isolation_no_module_resolution() {
    let dir = TempDir::new("iso");
    let sentinel = dir.path().join("shared.py");
    fs::write(&sentinel, b"inert sentinel\n").expect("write sentinel");
    let (code, _, stderr) = run_pipe(&["analyze", "--json"], B_TRACE, Some(dir.path()));
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    assert_eq!(
        fs::read(&sentinel).expect("read sentinel"),
        b"inert sentinel\n"
    );
    let count = fs::read_dir(dir.path()).unwrap().count();
    assert_eq!(count, 1);
}
