//! Wire tests for the reference Linux target. No shared code with the reader.
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_py-import-xray");
const HEADER: &str = "import time: self [us] | cumulative | imported package\n";
const A: &[u8] = include_bytes!("data/a.trace");
const B: &[u8] = include_bytes!("data/b.trace");
const AT: &[u8] = include_bytes!("data/a.txt");
const AJ: &[u8] = include_bytes!("data/a.json");
const T: &[&[u8]] = &[b"report"];
const J: &[&[u8]] = &[b"report", b"--json"];

#[derive(PartialEq, Debug)]
struct Outcome(i32, Vec<u8>, Vec<u8>);

fn ok(stdout: &[u8]) -> Outcome {
    Outcome(0, stdout.to_vec(), vec![])
}

fn error(exit: i32, code: &str, line: usize) -> Outcome {
    Outcome(
        exit,
        vec![],
        format!("error {code} line={line}\n").into_bytes(),
    )
}

#[derive(Clone, Copy, Debug)]
enum Setup<'a> {
    Pipe,
    Bytewise,
    HoldOpen,
    Directory,
    Full,
    ClosedIn,
    ClosedOut,
    ClosedErr,
    Isolated(&'a Path),
}
use Setup::*;

fn run(label: &str, args: &[&[u8]], input: &[u8], setup: Setup, expected: Outcome) {
    // Only the test harness manipulates descriptors. Fixed shell fragments
    // perform real closures at exec; the binary and args are positional data.
    let mut cmd = match setup {
        ClosedIn | ClosedOut | ClosedErr => {
            let mut shell = Command::new("/bin/bash");
            let script = match setup {
                ClosedIn => "exec \"$@\" 0<&-",
                ClosedOut => "exec \"$@\" 1>&-",
                _ => "exec \"$@\" 2>&-",
            };
            shell.args(["-c", script, "close", BIN]);
            shell
        }
        _ => Command::new(BIN),
    };
    cmd.env_clear()
        .env("PATH", "")
        .args(args.iter().map(|a| OsStr::from_bytes(a)));
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match setup {
        Directory => cmd.stdin(File::open(".").unwrap()),
        Full => cmd.stdout(File::options().write(true).open("/dev/full").unwrap()),
        Isolated(dir) => cmd.current_dir(dir),
        _ => &mut cmd,
    };
    let mut child = cmd.spawn().unwrap();
    if let Some(mut pipe) = child.stdin.take() {
        if matches!(setup, Bytewise) {
            for byte in input {
                pipe.write_all(&[*byte]).unwrap();
            }
        } else {
            pipe.write_all(input).unwrap();
        }
        if matches!(setup, HoldOpen) {
            // Only short diagnostics/help are expected here. Don't signal EOF
            // to a reader that incorrectly waits for it.
            let start = Instant::now();
            while child.try_wait().unwrap().is_none() {
                if start.elapsed() > Duration::from_secs(10) {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("{label} waited with stdin open");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
    let output = child.wait_with_output().unwrap();
    let observed = Outcome(
        output.status.code().expect("signal"),
        output.stdout,
        output.stderr,
    );
    // Optional, lossless transcripts of synthetic test traffic, never used as oracles.
    if std::env::var_os("XRAY_TEST_TRANSCRIPT").is_some() {
        println!(
            "WIRE\t{label}\t{setup:?}\t{args:02x?}\t{}\t{input:02x?}\t{:02x?}\t{:02x?}",
            observed.0, observed.1, observed.2
        );
    }
    assert!(observed == expected, "{label} {args:?}: got exit {}, stderr {:?}, stdout length {}; expected {}, {:?}, {} bytes; first stdout difference {:?}",
        observed.0, String::from_utf8_lossy(&observed.2), observed.1.len(), expected.0,
        String::from_utf8_lossy(&expected.2), expected.1.len(),
        observed.1.iter().zip(&expected.1).position(|(a,b)| a!=b));
}

fn reject(label: &str, input: &[u8], exit: i32, code: &str, line: usize) {
    for args in [T, J] {
        run(label, args, input, Pipe, error(exit, code, line));
    }
}

#[test]
fn m01_arguments_without_eof() {
    run(
        "01-help",
        &[b"--help"],
        b"",
        HoldOpen,
        ok(b"usage: py-import-xray report [--json] < trace\n"),
    );
    let cases: &[(&str, &[&[u8]])] = &[
        ("01-none", &[]),
        ("01-path", &[b"report", b"run.py"]),
        ("01-duplicate", &[b"report", b"--json", b"--json"]),
        ("01-order", &[b"--json", b"report"]),
        ("01-command", &[b"report", b"--", b"command"]),
        ("01-raw", &[b"\xff"]),
        ("01-extra", &[b"--help", b"report"]),
    ];
    for (label, args) in cases {
        run(label, args, b"", HoldOpen, error(2, "E_USAGE", 0));
    }
}

#[test]
fn m02_m03_m04_m09_complete_pair() {
    for setup in [Pipe, Bytewise] {
        run("02+03+04+09-A", T, A, setup, ok(AT));
        run("02+03+04+09-A", J, A, setup, ok(AJ));
        run(
            "02+03+04+09-B",
            T,
            B,
            setup,
            ok(include_bytes!("data/b.txt")),
        );
        run(
            "02+03+04+09-B",
            J,
            B,
            setup,
            ok(include_bytes!("data/b.json")),
        );
    }
}

const TEXT: &str = "py-import-xray/1 cpy314-post/1 us\nprocess_us=unknown coverage=unknown critical_path=unknown\n";
const JSON: &str = r#"{"schema":"py-import-xray/1","dialect":"cpy314-post/1","process_us":null,"coverage":"unknown","critical_path":null,"#;

// The expected bodies below are literal, including both permutations of the IDs.
fn example(label: &str, body: &str, text: &str, json: &str) {
    let input = format!("{HEADER}{body}");
    run(
        label,
        T,
        input.as_bytes(),
        Pipe,
        ok(format!("{TEXT}{text}").as_bytes()),
    );
    run(
        label,
        J,
        input.as_bytes(),
        Pipe,
        ok(format!("{JSON}{json}\n").as_bytes()),
    );
}

#[test]
fn m05_absent_vs_zero() {
    example(
        "05-cache-only",
        "import time: cached | cached | sys\n",
        "timed=0 cached=1 self_sum_us=- root_inclusive_sum_us=- gap_rows=0
id kind self inclusive gap tree
1 cached - - - sys
self_sum timed cached name
- 0 1 sys
",
        r#""timed":0,"cached":1,"self_sum_us":null,"root_inclusive_sum_us":null,"gap_rows":0,"events":[{"id":1,"parent":null,"depth":0,"name":"sys","kind":"cached","self_us":null,"inclusive_us":null,"gap_us":null}],"names":[{"name":"sys","timed":0,"cached":1,"self_sum_us":null}]}"#,
    );
    example(
        "05-timed-zero",
        "import time: 0 | 0 | z\nimport time: cached | cached | A\nimport time: 0 | 0 | Z\n",
        "timed=2 cached=1 self_sum_us=0 root_inclusive_sum_us=0 gap_rows=0
id kind self inclusive gap tree
1 timed 0 0 0 z
2 cached - - - A
3 timed 0 0 0 Z
self_sum timed cached name
0 1 0 Z
0 1 0 z
- 0 1 A
",
        r#""timed":2,"cached":1,"self_sum_us":0,"root_inclusive_sum_us":0,"gap_rows":0,"events":[{"id":1,"parent":null,"depth":0,"name":"z","kind":"timed","self_us":0,"inclusive_us":0,"gap_us":0},{"id":2,"parent":null,"depth":0,"name":"A","kind":"cached","self_us":null,"inclusive_us":null,"gap_us":null},{"id":3,"parent":null,"depth":0,"name":"Z","kind":"timed","self_us":0,"inclusive_us":0,"gap_us":0}],"names":[{"name":"Z","timed":1,"cached":0,"self_sum_us":0},{"name":"z","timed":1,"cached":0,"self_sum_us":0},{"name":"A","timed":0,"cached":1,"self_sum_us":null}]}"#,
    );
}

#[test]
fn m06_new_subtree() {
    example("06-new-subtree", "import time: 1 | 1 | a\nimport time: 2 | 2 |     leaf\nimport time: 3 | 5 |   inner\nimport time: 4 | 9 | outer\n",
"timed=4 cached=0 self_sum_us=10 root_inclusive_sum_us=10 gap_rows=0
id kind self inclusive gap tree
1 timed 1 1 0 a
4 timed 4 9 0 outer
3 timed 3 5 0   inner
2 timed 2 2 0     leaf
self_sum timed cached name
4 1 0 outer
3 1 0 inner
2 1 0 leaf
1 1 0 a
",
r#""timed":4,"cached":0,"self_sum_us":10,"root_inclusive_sum_us":10,"gap_rows":0,"events":[{"id":1,"parent":null,"depth":0,"name":"a","kind":"timed","self_us":1,"inclusive_us":1,"gap_us":0},{"id":2,"parent":3,"depth":2,"name":"leaf","kind":"timed","self_us":2,"inclusive_us":2,"gap_us":0},{"id":3,"parent":4,"depth":1,"name":"inner","kind":"timed","self_us":3,"inclusive_us":5,"gap_us":0},{"id":4,"parent":null,"depth":0,"name":"outer","kind":"timed","self_us":4,"inclusive_us":9,"gap_us":0}],"names":[{"name":"outer","timed":1,"cached":0,"self_sum_us":4},{"name":"inner","timed":1,"cached":0,"self_sum_us":3},{"name":"leaf","timed":1,"cached":0,"self_sum_us":2},{"name":"a","timed":1,"cached":0,"self_sum_us":1}]}"#);
}

#[test]
fn m07_signed_gaps() {
    example(
        "07-cancel",
        "import time: 1 | 2 | a\nimport time: 1 | 1 |   b\nimport time: 2 | 2 | c\n",
        "timed=3 cached=0 self_sum_us=4 root_inclusive_sum_us=4 gap_rows=2
id kind self inclusive gap tree
1 timed 1 2 1 a
3 timed 2 2 -1 c
2 timed 1 1 0   b
self_sum timed cached name
2 1 0 c
1 1 0 a
1 1 0 b
",
        r#""timed":3,"cached":0,"self_sum_us":4,"root_inclusive_sum_us":4,"gap_rows":2,"events":[{"id":1,"parent":null,"depth":0,"name":"a","kind":"timed","self_us":1,"inclusive_us":2,"gap_us":1},{"id":2,"parent":3,"depth":1,"name":"b","kind":"timed","self_us":1,"inclusive_us":1,"gap_us":0},{"id":3,"parent":null,"depth":0,"name":"c","kind":"timed","self_us":2,"inclusive_us":2,"gap_us":-1}],"names":[{"name":"c","timed":1,"cached":0,"self_sum_us":2},{"name":"a","timed":1,"cached":0,"self_sum_us":1},{"name":"b","timed":1,"cached":0,"self_sum_us":1}]}"#,
    );
    example(
        "07-missing-child",
        "import time:        40 |         40 |     shared
import time:        60 |        100 |   cli.config
import time:    cached |     cached |     shared
import time:        30 |        150 |   cli.render
import time:        50 |        300 | cli
import time:        25 |         25 |   _accel
import time:        15 |         40 | report
",
        "timed=6 cached=1 self_sum_us=220 root_inclusive_sum_us=340 gap_rows=1
id kind self inclusive gap tree
5 timed 50 300 0 cli
2 timed 60 100 0   cli.config
1 timed 40 40 0     shared
4 timed 30 150 120   cli.render
3 cached - - -     shared
7 timed 15 40 0 report
6 timed 25 25 0   _accel
self_sum timed cached name
60 1 0 cli.config
50 1 0 cli
40 1 1 shared
30 1 0 cli.render
25 1 0 _accel
15 1 0 report
",
        r#""timed":6,"cached":1,"self_sum_us":220,"root_inclusive_sum_us":340,"gap_rows":1,"events":[{"id":1,"parent":2,"depth":2,"name":"shared","kind":"timed","self_us":40,"inclusive_us":40,"gap_us":0},{"id":2,"parent":5,"depth":1,"name":"cli.config","kind":"timed","self_us":60,"inclusive_us":100,"gap_us":0},{"id":3,"parent":4,"depth":2,"name":"shared","kind":"cached","self_us":null,"inclusive_us":null,"gap_us":null},{"id":4,"parent":5,"depth":1,"name":"cli.render","kind":"timed","self_us":30,"inclusive_us":150,"gap_us":120},{"id":5,"parent":null,"depth":0,"name":"cli","kind":"timed","self_us":50,"inclusive_us":300,"gap_us":0},{"id":6,"parent":7,"depth":1,"name":"_accel","kind":"timed","self_us":25,"inclusive_us":25,"gap_us":0},{"id":7,"parent":null,"depth":0,"name":"report","kind":"timed","self_us":15,"inclusive_us":40,"gap_us":0}],"names":[{"name":"cli.config","timed":1,"cached":0,"self_sum_us":60},{"name":"cli","timed":1,"cached":0,"self_sum_us":50},{"name":"shared","timed":1,"cached":1,"self_sum_us":40},{"name":"cli.render","timed":1,"cached":0,"self_sum_us":30},{"name":"_accel","timed":1,"cached":0,"self_sum_us":25},{"name":"report","timed":1,"cached":0,"self_sum_us":15}]}"#,
    );
}

#[test]
fn m08_missing_whole_root() {
    example(
        "08-missing-root",
        "import time:        40 |         40 |     shared
import time:        60 |        100 |   cli.config
import time:    cached |     cached |     shared
import time:       120 |        120 |     _accel
import time:        30 |        150 |   cli.render
import time:        50 |        300 | cli
",
        "timed=5 cached=1 self_sum_us=300 root_inclusive_sum_us=300 gap_rows=0
id kind self inclusive gap tree
6 timed 50 300 0 cli
2 timed 60 100 0   cli.config
1 timed 40 40 0     shared
5 timed 30 150 0   cli.render
3 cached - - -     shared
4 timed 120 120 0     _accel
self_sum timed cached name
120 1 0 _accel
60 1 0 cli.config
50 1 0 cli
40 1 1 shared
30 1 0 cli.render
",
        r#""timed":5,"cached":1,"self_sum_us":300,"root_inclusive_sum_us":300,"gap_rows":0,"events":[{"id":1,"parent":2,"depth":2,"name":"shared","kind":"timed","self_us":40,"inclusive_us":40,"gap_us":0},{"id":2,"parent":6,"depth":1,"name":"cli.config","kind":"timed","self_us":60,"inclusive_us":100,"gap_us":0},{"id":3,"parent":5,"depth":2,"name":"shared","kind":"cached","self_us":null,"inclusive_us":null,"gap_us":null},{"id":4,"parent":5,"depth":2,"name":"_accel","kind":"timed","self_us":120,"inclusive_us":120,"gap_us":0},{"id":5,"parent":6,"depth":1,"name":"cli.render","kind":"timed","self_us":30,"inclusive_us":150,"gap_us":0},{"id":6,"parent":null,"depth":0,"name":"cli","kind":"timed","self_us":50,"inclusive_us":300,"gap_us":0}],"names":[{"name":"_accel","timed":1,"cached":0,"self_sum_us":120},{"name":"cli.config","timed":1,"cached":0,"self_sum_us":60},{"name":"cli","timed":1,"cached":0,"self_sum_us":50},{"name":"shared","timed":1,"cached":1,"self_sum_us":40},{"name":"cli.render","timed":1,"cached":0,"self_sum_us":30}]}"#,
    );
}

fn invalid(label: &str, body: &[u8], code: &str, line: usize) {
    reject(label, &[HEADER.as_bytes(), body].concat(), 3, code, line);
}

#[test]
fn m10_header_and_framing() {
    reject("10-empty", b"", 3, "E_HEADER", 1);
    reject(
        "10-unsupported-ms",
        b"import time: self [ms] | cumulative | imported package\nimport time: 1 | 1 | a\n",
        3,
        "E_HEADER",
        1,
    );
    reject(
        "10-no-header",
        b"import time: 1 | 1 | a\n",
        3,
        "E_HEADER",
        1,
    );
    invalid("10-header-only", b"", "E_EMPTY", 2);
    invalid(
        "10-second-header",
        b"import time: 1 | 1 | a\nimport time: self [us] | cumulative | imported package\n",
        "E_HEADER",
        3,
    );
    reject(
        "10-header-lf",
        HEADER.trim_end_matches('\n').as_bytes(),
        3,
        "E_TRUNCATED",
        1,
    );
    reject(
        "10-header-long",
        format!("{}\n", "a".repeat(513)).as_bytes(),
        4,
        "E_LINE",
        1,
    );
    reject("10-header-order", &[0; 513], 4, "E_LINE", 1);
    reject("10-header-unterminated", b"\r", 3, "E_TRUNCATED", 1);
    reject("10-header-byte", b"\r\n", 3, "E_BYTE", 1);
}

#[test]
fn m11_structure() {
    invalid(
        "11-missing-parent",
        b"import time: 1 | 1 | a\nimport time: 25 | 25 |   _accel\n",
        "E_ORPHAN",
        3,
    );
    invalid(
        "11-skipped-level",
        b"import time: 2 | 2 |     leaf\nimport time: 4 | 9 | outer\n",
        "E_ORPHAN",
        2,
    );
    invalid(
        "11-cache-as-parent",
        b"import time: 2 | 2 |   leaf\nimport time: cached | cached | outer\n",
        "E_CACHE_PARENT",
        2,
    );
    invalid(
        "11-two-orphans",
        b"import time: 1 | 1 |   x\nimport time: 1 | 1 |   y\n",
        "E_ORPHAN",
        3,
    );
    invalid("11-no-stale-parent",b"import time: 1 | 1 |     a\nimport time: 1 | 1 | b\nimport time: 1 | 1 |   c\nimport time: 1 | 2 | d\n","E_ORPHAN",2);
    reject(
        "11-A-last-row",
        A.strip_suffix(b"import time:        15 |         40 | report\n")
            .unwrap(),
        3,
        "E_ORPHAN",
        8,
    );
}

#[test]
fn m12_row_syntax() {
    invalid(
        "12-bad-middle",
        b"import time: 1 | 1 |   x\nwarning: loader\nimport time: 1 | 2 | p\n",
        "E_ROW",
        3,
    );
    for (label, body) in [
        ("12-missing-column", "import time: 1 | a\n"),
        ("12-blank", "\n"),
        ("12-mixed-cache", "import time: cached | 0 | sys\n"),
        ("12-signed", "import time: -1 | 1 | a\n"),
        ("12-fraction", "import time: 0.1 | 1 | a\n"),
        ("12-leading-zero", "import time: 01 | 1 | a\n"),
        (
            "12-number-order",
            "import time: 1000000000000 | cached | a\n",
        ),
        ("12-leading-pad", "import time:1 | 1 | a\n"),
        ("12-pad", "import time: 1 |1 | a\n"),
        ("12-right-pad", "import time: 1  | 1 | a\n"),
        ("12-separator", "import time: 1 | 1 |a\n"),
        ("12-extra-pipe", "import time: 1 | 1 | a|b\n"),
        ("12-first", "oops\nimport time: 1 | 0 | bad\n"),
    ] {
        invalid(label, body.as_bytes(), "E_ROW", 2);
    }
    invalid("12-inverted", b"import time: 2 | 1 | a\n", "E_ORDER", 2);
    invalid("12-odd-indent", b"import time: 1 | 1 |  a\n", "E_INDENT", 2);
}

#[test]
fn m13_bytes_and_names() {
    invalid(
        "13-ansi",
        b"import time: 1 | 1 | ok\nimport time: 2 | 2 | bad\x1b[31mred\x1b[0m\n",
        "E_BYTE",
        3,
    );
    let bad_bytes: &[(&str, &[u8])] = &[
        ("13-tab", b"\tx"),
        ("13-nul", b"ab\0cd"),
        ("13-crlf", b"a\r"),
        ("13-unicode", b"caf\xc3\xa9"),
        ("13-del", b"\x7f"),
        ("13-ff", b"\xff"),
    ];
    for &(label, name) in bad_bytes {
        invalid(
            label,
            &[b"import time: 1 | 1 | ", name, b"\n"].concat(),
            "E_BYTE",
            2,
        );
    }
    for (label, name) in [
        ("13-path", "../x"),
        ("13-empty-component", "a..b"),
        ("13-empty-name", ""),
        ("13-quote", "a\""),
        ("13-space", "a "),
        ("13-dot", "x."),
        ("13-digit", "a.2x"),
    ] {
        invalid(
            label,
            format!("import time: 1 | 1 | {name}\n").as_bytes(),
            "E_NAME",
            2,
        );
    }
}

#[test]
fn m14_lexical_before_structural() {
    invalid(
        "14-truncated-token",
        b"import time: 1 | 1 | a\nimport time: 88 |",
        "E_TRUNCATED",
        3,
    );
    invalid(
        "14-truncated-lf",
        b"import time: 1 | 1 | a",
        "E_TRUNCATED",
        2,
    );
    invalid(
        "14-phase-order",
        b"import time: 1 | 1 |     x\nimport time: 0 | 0 | y\nimport time: 1 |",
        "E_TRUNCATED",
        4,
    );
    reject("14-A-lf", &A[..A.len() - 1], 3, "E_TRUNCATED", 9);
}

// Only two closed-form families for large witnesses: identical independent
// roots in ascending order, or one chain printed in descending order.
fn boundary(label: &str, input: &str, n: usize, name: &str, value: u64, sum: u64, chain: bool) {
    use std::fmt::Write;
    let mut text = format!("{TEXT}timed={n} cached=0 self_sum_us={sum} root_inclusive_sum_us={sum} gap_rows=0\nid kind self inclusive gap tree\n");
    let mut events = Vec::new();
    for i in 1..=n {
        if chain {
            let id = n + 1 - i;
            writeln!(text, "{id} timed 1 {id} 0 {}{name}", "  ".repeat(i - 1)).unwrap();
        } else {
            writeln!(text, "{i} timed {value} {value} 0 {name}").unwrap();
        }
        let (parent, depth, inc) = if chain {
            (
                if i == n {
                    "null".into()
                } else {
                    (i + 1).to_string()
                },
                n - i,
                i as u64,
            )
        } else {
            ("null".into(), 0, value)
        };
        events.push(format!(r#"{{"id":{i},"parent":{parent},"depth":{depth},"name":"{name}","kind":"timed","self_us":{value},"inclusive_us":{inc},"gap_us":0}}"#));
    }
    writeln!(text, "self_sum timed cached name\n{sum} {n} 0 {name}").unwrap();
    let json = format!(
        r#"{JSON}"timed":{n},"cached":0,"self_sum_us":{sum},"root_inclusive_sum_us":{sum},"gap_rows":0,"events":[{}],"names":[{{"name":"{name}","timed":{n},"cached":0,"self_sum_us":{sum}}}]}}
"#,
        events.join(",")
    );
    run(label, T, input.as_bytes(), Pipe, ok(text.as_bytes()));
    run(label, J, input.as_bytes(), Pipe, ok(json.as_bytes()));
}

#[test]
fn m15_number_and_rows() {
    let max = "import time: 999999999999 | 999999999999 | a\n";
    boundary(
        "15+20-number",
        &format!("{HEADER}{max}"),
        1,
        "a",
        999999999999,
        999999999999,
        false,
    );
    reject(
        "15-number-excess",
        format!("{HEADER}import time: 1000000000000 | 1000000000000 | a\n").as_bytes(),
        4,
        "E_NUMBER",
        2,
    );
    reject(
        "15-huge",
        format!("{HEADER}import time: 0 | 184467440737095516160000000000 | a\n").as_bytes(),
        4,
        "E_NUMBER",
        2,
    );
    let rows = format!("{HEADER}{}", max.repeat(2048));
    assert_eq!(rows.len(), 92215);
    boundary(
        "15+20-rows",
        &rows,
        2048,
        "a",
        999999999999,
        2047999999997952,
        false,
    );
    reject(
        "15-rows-excess",
        format!("{rows}{max}").as_bytes(),
        4,
        "E_ROWS",
        2050,
    );
    reject(
        "15-rows-first",
        format!("{rows}{}", "x".repeat(513)).as_bytes(),
        4,
        "E_ROWS",
        2050,
    );
}

fn padded(pad: usize) -> String {
    format!("import time:{} 1 | 1 | a\n", " ".repeat(pad))
}

#[test]
fn m16_line_name_depth() {
    let line = |n| format!("{HEADER}{}", padded(n));
    boundary("16+20-line", &line(490), 1, "a", 1, 1, false);
    reject("16-line-excess", line(491).as_bytes(), 4, "E_LINE", 2);
    let named = |n| format!("{HEADER}import time: 1 | 1 | {}\n", "a".repeat(n));
    boundary("16+20-name", &named(128), 1, &"a".repeat(128), 1, 1, false);
    reject("16-name-excess", named(129).as_bytes(), 4, "E_NAME_SIZE", 2);
    let chain = |n| {
        let mut input = HEADER.to_owned();
        for d in (0..n).rev() {
            input.push_str(&format!(
                "import time: 1 | {} | {}a\n",
                n - d,
                "  ".repeat(d)
            ));
        }
        input
    };
    boundary("16+20-depth", &chain(33), 33, "a", 1, 33, true);
    reject("16-depth-excess", chain(34).as_bytes(), 4, "E_DEPTH", 2);
}

#[test]
fn m17_bytes_before_syntax() {
    let prefix = format!("{HEADER}{}", padded(489).repeat(511));
    let exact = prefix.clone() + &padded(434);
    assert_eq!(exact.len(), 262144);
    boundary("17+20-bytes", &exact, 512, "a", 1, 512, false);
    let mut excess = (prefix + &padded(435)).into_bytes();
    assert_eq!(excess.len(), 262145);
    for args in [T, J] {
        run(
            "17-bytes-excess",
            args,
            &excess,
            HoldOpen,
            error(4, "E_BYTES", 0),
        );
    }
    excess[0] = 0;
    reject("17-bytes-first", &excess, 4, "E_BYTES", 0);
}

#[test]
fn m18_io_and_runtime_descriptor_sanitization() {
    for args in [T, J] {
        run("18-directory", args, b"", Directory, error(5, "E_READ", 0));
        run("18-full", args, A, Full, error(5, "E_WRITE", 0));
        run("18-closed-in", args, b"", ClosedIn, error(3, "E_HEADER", 1));
        run("18-closed-out", args, A, ClosedOut, ok(b""));
        run(
            "18-closed-err",
            args,
            b"",
            ClosedErr,
            Outcome(3, vec![], vec![]),
        );
    }
}

fn snapshot(dir: &Path) -> Vec<(std::ffi::OsString, Vec<u8>)> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let file = entry.unwrap();
            assert!(file.file_type().unwrap().is_file());
            (file.file_name(), fs::read(file.path()).unwrap())
        })
        .collect()
}

#[test]
fn m19_no_module_resolution() {
    use std::os::unix::fs::DirBuilderExt;
    let dir = std::env::temp_dir().join(format!("xray-isolation-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let sentinel = dir.join("shared.py");
    fs::write(&sentinel, b"inert sentinel text\n").unwrap();
    let before = snapshot(&dir);
    let setup = Isolated(&dir);
    run("19-A", T, A, setup, ok(AT));
    run("19-A", J, A, setup, ok(AJ));
    for args in [T, J] {
        run(
            "19-path",
            args,
            format!("{HEADER}import time: 1 | 1 | ../x\n").as_bytes(),
            setup,
            error(3, "E_NAME", 2),
        );
    }
    run(
        "19-argv",
        &[b"report", b"run.py"],
        b"",
        setup,
        error(2, "E_USAGE", 0),
    );
    assert_eq!(snapshot(&dir), before);
    fs::remove_file(sentinel).unwrap();
    fs::remove_dir(dir).unwrap();
}
