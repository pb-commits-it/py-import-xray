#![forbid(unsafe_code)]

//! Release hygiene checks for packaging metadata, documentation disclosures,
//! CI surface absence, and local-path or attribution markers.

use std::env;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_TEMP_ID: AtomicUsize = AtomicUsize::new(0);

fn manifest_dir() -> PathBuf {
    match env::var_os("CARGO_MANIFEST_DIR") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => env::current_dir().expect("failed to resolve current working directory"),
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let base = env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("py-import-xray-hygiene-{tag}-{pid}-{seq}"));
            match fs::DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Self { path: candidate },
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    panic!(
                        "failed to create temporary directory {}: {err}",
                        candidate.display()
                    )
                }
            }
        }
        panic!("exhausted temporary directory attempts for {tag}");
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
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

fn check_no_ci_surface(root: &Path) -> Result<(), String> {
    const PROHIBITED: &[&str] = &[
        ".github",
        ".gitlab-ci.yml",
        ".travis.yml",
        "Jenkinsfile",
        ".circleci",
    ];
    let mut found = Vec::new();
    for entry in PROHIBITED {
        let candidate = root.join(entry);
        if candidate.symlink_metadata().is_ok() {
            found.push((*entry).to_owned());
        }
    }
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "prohibited CI surface present under {}: {}",
            root.display(),
            found.join(", ")
        ))
    }
}

fn collect_matching_files(
    dir: &Path,
    rel_prefix: &str,
    extension: Option<&str>,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("failed reading {}: {err}", dir.display())),
    };
    let mut discovered = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("failed iterating {}: {err}", dir.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|err| format!("failed inspecting {}: {err}", path.display()))?;
        if !file_type.is_file() {
            continue;
        }
        if let Some(ext) = extension {
            if path.extension().and_then(|s| s.to_str()) != Some(ext) {
                continue;
            }
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        discovered.push((format!("{rel_prefix}/{name}"), path));
    }
    discovered.sort_by(|a, b| a.0.cmp(&b.0));
    out.extend(discovered);
    Ok(())
}

fn check_product_hygiene(root: &Path) -> Result<(), String> {
    let mut files = Vec::new();
    for rel in ["Cargo.toml", "Cargo.lock", "LICENSE", "README.md"] {
        let path = root.join(rel);
        if path.is_file() {
            files.push((rel.to_owned(), path));
        }
    }
    collect_matching_files(&root.join("src"), "src", Some("rs"), &mut files)?;
    collect_matching_files(&root.join("scripts"), "scripts", Some("sh"), &mut files)?;
    collect_matching_files(&root.join("tests"), "tests", Some("rs"), &mut files)?;
    collect_matching_files(
        &root.join("tests").join("data"),
        "tests/data",
        None,
        &mut files,
    )?;

    let unix_home = concat!("/", "home", "/");
    let macos_users = concat!("/", "Users", "/");
    let windows_users = concat!("c:\\", "users", "\\");
    let file_uri = concat!("file", "://");
    let co_author = concat!("co-authored", "-by:");

    let mut findings = Vec::new();
    for (rel, path) in files {
        let bytes =
            fs::read(&path).map_err(|err| format!("failed reading {}: {err}", path.display()))?;
        let text = String::from_utf8_lossy(&bytes);
        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let lower = line.to_ascii_lowercase();
            if line.contains(unix_home) {
                findings.push(format!("{rel}:{line_no}: local Unix home path prefix"));
            }
            if line.contains(macos_users) {
                findings.push(format!("{rel}:{line_no}: local macOS home path prefix"));
            }
            if lower.contains(windows_users) {
                findings.push(format!("{rel}:{line_no}: local Windows user path prefix"));
            }
            if lower.contains(file_uri) {
                findings.push(format!("{rel}:{line_no}: local file URI"));
            }
            if lower.contains(co_author) {
                findings.push(format!("{rel}:{line_no}: co-author attribution trailer"));
            }
        }
    }

    if findings.is_empty() {
        Ok(())
    } else {
        Err(findings.join("\n"))
    }
}

#[test]
fn h01_license_file_and_cargo_spdx_match() {
    let root = manifest_dir();
    let mut errors = Vec::new();

    let license_path = root.join("LICENSE");
    match fs::read(&license_path) {
        Ok(bytes) => {
            if bytes.is_empty() {
                errors.push("LICENSE is empty".to_owned());
            } else if !bytes.ends_with(b"\n") {
                errors.push("LICENSE must end with LF".to_owned());
            }
            if let Some((pos, byte)) = bytes
                .iter()
                .copied()
                .enumerate()
                .find(|&(_, b)| b != b'\n' && !(0x20..=0x7e).contains(&b))
            {
                errors.push(format!(
                    "LICENSE contains non-printable-ASCII byte 0x{byte:02x} at offset {pos}"
                ));
            }
            match String::from_utf8(bytes) {
                Ok(text) => {
                    for required in [
                        "MIT License",
                        "Copyright (c) 2026 pb-commits-it",
                        "Permission is hereby granted, free of charge",
                        "THE SOFTWARE IS PROVIDED \"AS IS\"",
                    ] {
                        if !text.contains(required) {
                            errors.push(format!("LICENSE missing required text: {required}"));
                        }
                    }
                }
                Err(err) => errors.push(format!("LICENSE is not valid UTF-8: {err}")),
            }
        }
        Err(err) => errors.push(format!(
            "missing LICENSE at {}: {err}",
            license_path.display()
        )),
    }

    let cargo_path = root.join("Cargo.toml");
    match fs::read_to_string(&cargo_path) {
        Ok(cargo_toml) => {
            let mut in_package = false;
            let mut has_package = false;
            let mut has_mit_license = false;
            let mut has_publish_false = false;

            for (idx, raw_line) in cargo_toml.lines().enumerate() {
                let line_no = idx + 1;
                let line = strip_toml_comment(raw_line).trim();
                if line.is_empty() {
                    continue;
                }
                if line.starts_with('[') {
                    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
                    in_package = compact == "[package]";
                    if in_package {
                        has_package = true;
                    } else {
                        let lower = compact.to_ascii_lowercase();
                        let inner = lower.trim_matches(|c| c == '[' || c == ']');
                        let has_dep_segment = inner.split('.').any(|seg| {
                            matches!(
                                seg,
                                "dependencies" | "dev-dependencies" | "build-dependencies"
                            )
                        });
                        if has_dep_segment {
                            errors.push(format!(
                                "Cargo.toml:{line_no}: forbidden dependency section {line}"
                            ));
                        }
                    }
                    continue;
                }

                if let Some((key, value)) = line.split_once('=') {
                    let key_trimmed = key.trim();
                    let val_trimmed = value.trim();
                    let key_lower = key_trimmed.to_ascii_lowercase();
                    if key_lower.split('.').any(|seg| {
                        matches!(
                            seg,
                            "dependencies" | "dev-dependencies" | "build-dependencies"
                        )
                    }) {
                        errors.push(format!(
                            "Cargo.toml:{line_no}: forbidden dependency key {key_trimmed}"
                        ));
                    }
                    if in_package && key_trimmed == "license" && val_trimmed == "\"MIT\"" {
                        has_mit_license = true;
                    }
                    if in_package && key_trimmed == "publish" && val_trimmed == "false" {
                        has_publish_false = true;
                    }
                }
            }

            if !has_package {
                errors.push("Cargo.toml missing [package] section".to_owned());
            }
            if !has_mit_license {
                errors.push("Cargo.toml missing license = \"MIT\" under [package]".to_owned());
            }
            if !has_publish_false {
                errors.push("Cargo.toml missing publish = false under [package]".to_owned());
            }
        }
        Err(err) => errors.push(format!(
            "failed reading Cargo.toml at {}: {err}",
            cargo_path.display()
        )),
    }

    assert!(
        errors.is_empty(),
        "license and manifest checks failed:\n{}",
        errors.join("\n")
    );
}

#[test]
fn h02_readme_license_and_unverified_disclosure() {
    let root = manifest_dir();
    let readme_path = root.join("README.md");
    let raw = fs::read(&readme_path).expect("README.md must exist");
    assert!(!raw.contains(&b'\r'), "README.md must not contain CR bytes");
    assert!(
        !raw.contains(&b'\0'),
        "README.md must not contain NUL bytes"
    );

    let readme = String::from_utf8(raw).expect("README.md must be valid UTF-8");
    for (idx, line) in readme.lines().enumerate() {
        for ch in line.chars() {
            assert!(
                !is_disallowed_invisible_or_bidi(ch),
                "README.md:{} contains disallowed invisible/BiDi character U+{:04X}",
                idx + 1,
                ch as u32
            );
        }
    }

    assert!(
        readme.contains("cpy314-post/1"),
        "README.md must retain the cpy314-post/1 grammar identifier"
    );
    assert!(
        readme.contains("CPython 3.14.0") && readme.contains("unverified"),
        "README.md must retain the unverified CPython 3.14.0 disclosure"
    );

    let mut lines = readme.lines();
    let has_license_heading = lines.any(|line| line.trim() == "## License");
    assert!(
        has_license_heading,
        "README.md must contain a ## License section"
    );

    let mut section_body = String::new();
    for line in lines {
        if line.trim_start().starts_with("## ") {
            break;
        }
        section_body.push_str(line);
        section_body.push('\n');
    }
    assert!(
        section_body.contains("MIT") && section_body.contains("(LICENSE)"),
        "README.md ## License section must reference MIT and (LICENSE), got:\n{section_body}"
    );
}

#[test]
fn h03_zero_github_actions_and_ci_surface() {
    let root = manifest_dir();
    assert!(
        check_no_ci_surface(&root).is_ok(),
        "unexpected CI surface in repository: {:?}",
        check_no_ci_surface(&root)
    );

    let tmp = TempDirGuard::new("ci-surface");
    assert!(
        check_no_ci_surface(tmp.path()).is_ok(),
        "clean temporary directory should pass CI surface check"
    );
    let workflows = tmp.path().join(".github").join("workflows");
    fs::create_dir_all(&workflows).expect("failed to create synthetic workflows dir");
    fs::write(workflows.join("ci.yml"), b"name: ci\n").expect("failed to write synthetic ci.yml");

    let err = check_no_ci_surface(tmp.path())
        .expect_err("synthetic .github/workflows/ci.yml must fail closed");
    assert!(
        err.contains(".github"),
        "error must identify .github surface, got: {err}"
    );
}

#[test]
fn h04_zero_local_paths_or_attribution_markers() {
    let root = manifest_dir();
    if let Err(err) = check_product_hygiene(&root) {
        panic!("repository failed product hygiene check:\n{err}");
    }

    let tmp = TempDirGuard::new("product-hygiene");
    let synthetic = format!(
        "sample note: {}example/project\n{}: Example <example@example.invalid>\n",
        concat!("/", "home", "/"),
        concat!("Co-Authored", "-By")
    );
    fs::write(tmp.path().join("README.md"), synthetic.as_bytes())
        .expect("failed to write synthetic hygiene fixture");

    let err = check_product_hygiene(tmp.path())
        .expect_err("synthetic local path and co-author trailer must fail closed");
    assert!(
        err.contains("local Unix home path prefix"),
        "expected local Unix home path finding, got:\n{err}"
    );
    assert!(
        err.contains("co-author attribution trailer"),
        "expected co-author attribution finding, got:\n{err}"
    );
}
