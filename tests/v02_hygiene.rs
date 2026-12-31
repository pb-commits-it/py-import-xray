#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_py-import-xray");
const B_TRACE: &[u8] = include_bytes!("data/b.trace");

const VERBATIM_DISCLAIMER: &str =
    "`cpy314-post/1` names the grammar below, **not** a producer or a compatibility\n\
claim. Real CPython 3.14.0 trace formatting, cache spelling and placement,\n\
and loader behavior are **unverified**. In particular, `cached` in both\n\
columns is hypothetical until actually witnessed. A sample with no such\n\
row would not confirm it. Matching input does not establish version,\n\
completeness, serial execution or successful imports.\n";

fn manifest_dir() -> PathBuf {
    match env::var_os("CARGO_MANIFEST_DIR") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => env::current_dir().expect("resolve cwd"),
    }
}

fn is_disallowed_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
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
fn v02_version_flag_without_eof() {
    let (code, stdout, stderr) = run_hold_open(&["--version"]);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    assert_eq!(stdout, b"py-import-xray 0.2.0\n");

    let (bad_code, bad_out, bad_err) = run_hold_open(&["--version", "extra"]);
    assert_eq!(bad_code, 2);
    assert!(bad_out.is_empty());
    assert_eq!(bad_err, b"error E_USAGE line=0\n");
}

#[test]
fn v02_readme_preserves_verbatim_disclaimer() {
    let root = manifest_dir();
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    assert!(
        readme.contains(VERBATIM_DISCLAIMER),
        "README.md missing verbatim cpy314-post/1 disclosure"
    );
    let lines: Vec<&str> = readme.lines().collect();
    assert!(lines.len() >= 13, "README.md too short");
    let lines_8_to_13 = format!("{}\n", lines[7..13].join("\n"));
    assert_eq!(
        lines_8_to_13, VERBATIM_DISCLAIMER,
        "README.md lines 8..=13 must match verbatim v0.1 disclosure"
    );
}

#[test]
fn v02_svg_plates_pure_ascii_safe_and_sample_icicle_reproducible() {
    let root = manifest_dir();
    let plates_dir = root.join("docs").join("plates");
    let mut svg_files = Vec::new();
    for entry in fs::read_dir(&plates_dir).expect("read docs/plates") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("svg") {
            svg_files.push(path);
        }
    }
    svg_files.sort();
    assert!(
        svg_files.len() >= 2,
        "expected at least 2 SVG plates under docs/plates/"
    );

    for path in &svg_files {
        let bytes = fs::read(path).expect("read svg plate");
        assert!(
            bytes
                .iter()
                .all(|&b| b == b'\n' || (0x20..=0x7e).contains(&b)),
            "SVG plate {} contains non-printable-ASCII byte",
            path.display()
        );
        let text = String::from_utf8(bytes).expect("utf8");
        let trimmed = text.trim();
        assert!(
            trimmed.starts_with("<svg "),
            "SVG plate {} must start with <svg ",
            path.display()
        );
        assert!(
            trimmed.ends_with("</svg>"),
            "SVG plate {} must end with </svg>",
            path.display()
        );
        let lower = text.to_ascii_lowercase();
        assert!(
            !lower.contains("<script"),
            "SVG plate {} contains script element",
            path.display()
        );
        // Reject inline event handlers like onclick=, onload=, onmouseover=.
        let bytes_lower = lower.as_bytes();
        for i in 0..bytes_lower.len() {
            if bytes_lower[i..].starts_with(b"on")
                && (i == 0 || !bytes_lower[i - 1].is_ascii_alphanumeric())
            {
                let mut j = i + 2;
                while j < bytes_lower.len() && bytes_lower[j].is_ascii_alphabetic() {
                    j += 1;
                }
                if j > i + 2 && j < bytes_lower.len() && bytes_lower[j] == b'=' {
                    panic!(
                        "SVG plate {} contains inline event handler attribute near byte {i}",
                        path.display()
                    );
                }
            }
        }
    }

    // Verify docs/plates/sample-icicle.svg matches exact binary stdout.
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", "")
        .args([
            "export",
            "--to",
            "svg",
            "--title",
            "Sample b.trace import icicle",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn binary");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(B_TRACE).expect("write b.trace");
    }
    let out = child.wait_with_output().expect("wait child");
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());

    let committed = fs::read(plates_dir.join("sample-icicle.svg")).expect("read sample-icicle.svg");
    assert_eq!(
        committed, out.stdout,
        "docs/plates/sample-icicle.svg differs from binary export --to svg output"
    );
}

fn scan_dir_hygiene(dir: &Path, findings: &mut Vec<String>) {
    let unix_home = concat!("/", "home", "/");
    let macos_users = concat!("/", "Users", "/");
    let windows_users = concat!("c:\\", "users", "\\");
    let file_uri = concat!("file", "://");
    let co_author = concat!("co-authored", "-by:");

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            scan_dir_hygiene(&path, findings);
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let bytes = fs::read(&path).expect("read file");
        assert!(
            !bytes.contains(&b'\0'),
            "{} contains NUL byte",
            path.display()
        );
        let text = String::from_utf8(bytes).expect("valid utf8");
        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let lower = line.to_ascii_lowercase();
            if line.contains(unix_home) {
                findings.push(format!(
                    "{}:{line_no}: local Unix home path",
                    path.display()
                ));
            }
            if line.contains(macos_users) {
                findings.push(format!("{}:{line_no}: local user path", path.display()));
            }
            if lower.contains(windows_users) {
                findings.push(format!("{}:{line_no}: local Windows path", path.display()));
            }
            if lower.contains(file_uri) {
                findings.push(format!("{}:{line_no}: local file URI", path.display()));
            }
            if lower.contains(co_author) {
                findings.push(format!("{}:{line_no}: co-author trailer", path.display()));
            }
            for ch in line.chars() {
                if is_disallowed_invisible_or_bidi(ch) {
                    findings.push(format!(
                        "{}:{line_no}: disallowed BiDi/invisible U+{:04X}",
                        path.display(),
                        ch as u32
                    ));
                }
            }
        }
    }
}

#[test]
fn v02_plates_and_examples_hygiene() {
    let root = manifest_dir();
    let mut findings = Vec::new();
    scan_dir_hygiene(&root.join("docs").join("plates"), &mut findings);
    scan_dir_hygiene(&root.join("examples"), &mut findings);
    assert!(
        findings.is_empty(),
        "plates/examples hygiene failed:\n{}",
        findings.join("\n")
    );
}

#[test]
fn v02_opt_in_strict_top_level_tree_allowlist() {
    if env::var_os("XRAY_STRICT_TREE").is_none_or(|v| v != "1") {
        return;
    }
    let root = manifest_dir();
    let allowed: BTreeSet<&str> = [
        "Cargo.toml",
        "Cargo.lock",
        "LICENSE",
        "README.md",
        "src",
        "tests",
        "scripts",
        "examples",
        "docs",
    ]
    .into_iter()
    .collect();

    let mut unexpected = Vec::new();
    for entry in fs::read_dir(&root).expect("read repo root") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        // Always skip .git whether regular file (worktree) or directory.
        if name == ".git" {
            continue;
        }
        if !allowed.contains(name.as_str()) {
            unexpected.push(name);
        }
    }
    unexpected.sort();
    assert!(
        unexpected.is_empty(),
        "XRAY_STRICT_TREE=1 rejected unexpected top-level entries: {}",
        unexpected.join(", ")
    );
}
