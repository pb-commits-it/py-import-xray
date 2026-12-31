#!/usr/bin/env bash
set -euo pipefail
umask 077

export LC_ALL=C
export LANG=C
export TZ=UTC
export CARGO_NET_OFFLINE=true

die() {
  printf 'verify.sh: ERROR: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found on PATH: $1"
}

RUN_BENCH=0
RUN_LIVE_PYTHON=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --bench)
      RUN_BENCH=1
      shift
      ;;
    --live-python)
      RUN_LIVE_PYTHON=1
      shift
      ;;
    *)
      die "unknown option: $1 (supported: --bench, --live-python)"
      ;;
  esac
done

for cmd in cargo rustc cmp sha256sum mktemp install awk grep tee mkdir rm chmod find sort; do
  require_cmd "$cmd"
done

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd -P)"

IS_GIT_REPO=0
if [ -e "$REPO_ROOT/.git" ] || [ -L "$REPO_ROOT/.git" ]; then
  require_cmd git
  GIT_TOP="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --show-toplevel 2>/dev/null || true)"
  [ -n "$GIT_TOP" ] || die "not a git repository: $REPO_ROOT"
  GIT_TOP="$(CDPATH='' cd -- "$GIT_TOP" && pwd -P)"
  [ "$GIT_TOP" = "$REPO_ROOT" ] || die "script parent ($REPO_ROOT) does not match git toplevel ($GIT_TOP)"
  IS_GIT_REPO=1
fi

for req_file in \
  Cargo.toml \
  Cargo.lock \
  LICENSE \
  README.md \
  examples/bench.rs \
  docs/plates/v02-architecture.svg \
  docs/plates/sample-icicle.svg \
  tests/data/a.trace \
  tests/data/a.txt \
  tests/data/a.json \
  tests/data/b.trace \
  tests/data/b.txt \
  tests/data/b.json \
  tests/data/cpy312_sysconfig.trace \
  tests/data/cpy312_noisy.trace \
  tests/data/cpy312_glued.trace \
  tests/data/cpy312_interior_drop.trace
do
  [ -f "$REPO_ROOT/$req_file" ] || die "missing required file: $req_file"
done

check_clean_clone() {
  local phase="$1"
  local status_out
  if [ -e "$REPO_ROOT/target" ] || [ -L "$REPO_ROOT/target" ]; then
    die "repository contains in-tree target path ($phase): $REPO_ROOT/target"
  fi
  if [ "$IS_GIT_REPO" -eq 1 ]; then
    status_out="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" status --porcelain=v1 --untracked-files=all --ignored)"
    [ -z "$status_out" ] || die "repository working tree is not clean ($phase)"
  fi
}

snapshot_export_tree() {
  local out_file="$1"
  local rel_path file_sha
  (
    CDPATH='' cd -- "$REPO_ROOT"
    find . -mindepth 1 -print | LC_ALL=C sort >"$out_file.paths"
    : >"$out_file"
    while IFS= read -r rel_path; do
      if [ -L "$rel_path" ]; then
        printf 'L %s\n' "$rel_path" >>"$out_file"
      elif [ -d "$rel_path" ]; then
        printf 'D %s\n' "$rel_path" >>"$out_file"
      elif [ -f "$rel_path" ]; then
        read -r file_sha _ < <(sha256sum -- "$rel_path")
        printf 'F %s %s\n' "$file_sha" "$rel_path" >>"$out_file"
      else
        printf 'O %s\n' "$rel_path" >>"$out_file"
      fi
    done <"$out_file.paths"
  )
}

check_clean_clone "pre-check"

PRE_HEAD="export"
if [ "$IS_GIT_REPO" -eq 1 ]; then
  PRE_HEAD="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --verify 'HEAD^{commit}')"
fi
read -r PRE_LOCK_SHA _ < <(sha256sum -- "$REPO_ROOT/Cargo.lock")
[[ "$PRE_LOCK_SHA" =~ ^[0-9a-f]{64}$ ]] || die "failed computing Cargo.lock SHA-256"

TMP_BASE="${TMPDIR:-/tmp}"
[ -d "$TMP_BASE" ] || die "temporary base directory does not exist: $TMP_BASE"
TMP_BASE="$(CDPATH='' cd -- "$TMP_BASE" && pwd -P)"
case "$TMP_BASE" in
  "$REPO_ROOT"|"$REPO_ROOT"/*)
    die "TMPDIR must reside outside repository root: $TMP_BASE"
    ;;
esac

WORKDIR="$(mktemp -d "$TMP_BASE/py-import-xray-verify.XXXXXX")"
WORKDIR="$(CDPATH='' cd -- "$WORKDIR" && pwd -P)"
cleanup() {
  chmod -R u+w -- "$WORKDIR" 2>/dev/null || true
  rm -rf -- "$WORKDIR"
}
trap cleanup EXIT

export CARGO_TARGET_DIR="$WORKDIR/target"

case "$WORKDIR" in
  "$REPO_ROOT"|"$REPO_ROOT"/*)
    die "temporary workdir must reside outside repository root: $WORKDIR"
    ;;
esac
case "$CARGO_TARGET_DIR" in
  "$REPO_ROOT"|"$REPO_ROOT"/*)
    die "CARGO_TARGET_DIR must reside outside repository root: $CARGO_TARGET_DIR"
    ;;
esac

if [ "$IS_GIT_REPO" -eq 0 ]; then
  snapshot_export_tree "$WORKDIR/pre-tree.manifest"
fi

rustc --version
cargo --version
cargo fmt --version >/dev/null || die "cargo fmt is unavailable"
cargo clippy --version >/dev/null || die "cargo clippy is unavailable"

CDPATH='' cd -- "$REPO_ROOT"

printf 'verify.sh: [1/5] cargo fmt --check\n'
cargo fmt --check

printf 'verify.sh: [2/5] cargo clippy --offline --locked --all-targets -- -D warnings\n'
cargo clippy --offline --locked --all-targets -- -D warnings

printf 'verify.sh: [3/5] XRAY_STRICT_TREE=1 cargo test --offline --locked\n'
XRAY_STRICT_TREE=1 cargo test --offline --locked 2>&1 | tee "$WORKDIR/cargo-test.log"

awk '
  /^[[:space:]]*Running / {
    cur = ""
    if (index($0, "Running tests/cli.rs (") > 0) { cur = "cli"; seen["cli"] = 1 }
    else if (index($0, "Running tests/release_hygiene.rs (") > 0) { cur = "hygiene"; seen["hygiene"] = 1 }
    else if (index($0, "Running tests/cpy3_importtime.rs (") > 0) { cur = "cpy3"; seen["cpy3"] = 1 }
    else if (index($0, "Running tests/diff.rs (") > 0) { cur = "diff"; seen["diff"] = 1 }
    else if (index($0, "Running tests/analyze.rs (") > 0) { cur = "analyze"; seen["analyze"] = 1 }
    else if (index($0, "Running tests/check_export.rs (") > 0) { cur = "chkexp"; seen["chkexp"] = 1 }
    else if (index($0, "Running tests/adversarial_limits.rs (") > 0) { cur = "adv"; seen["adv"] = 1 }
    else if (index($0, "Running tests/v02_hygiene.rs (") > 0) { cur = "v02"; seen["v02"] = 1 }
    next
  }
  /^[[:space:]]*Doc-tests / {
    cur = "doctests"
    next
  }
  /^test result:/ {
    if ($0 !~ /^test result: ok\. [0-9]+ passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;/) {
      bad_result = 1
    }
    if (cur == "cli" && $0 ~ /^test result: ok\. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;/) {
      ok["cli"] = 1
    } else if (cur == "hygiene" && $0 ~ /^test result: ok\. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;/) {
      ok["hygiene"] = 1
    } else if (cur != "" && cur != "cli" && cur != "hygiene" && cur != "doctests" &&
               $0 ~ /^test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;/) {
      ok[cur] = 1
    }
    cur = ""
  }
  END {
    req[1] = "cli"; req[2] = "hygiene"; req[3] = "cpy3"; req[4] = "diff"
    req[5] = "analyze"; req[6] = "chkexp"; req[7] = "adv"; req[8] = "v02"
    if (bad_result) exit 1
    for (i = 1; i <= 8; i++) {
      k = req[i]
      if (!seen[k] || !ok[k]) exit 1
    }
  }
' "$WORKDIR/cargo-test.log" \
  || die "cargo test did not prove frozen tests (cli:16, hygiene:4) and all 6 v0.2 integration suites passed with 0 failed and 0 ignored"

printf 'verify.sh: [4/5] cargo build --offline --locked (debug and release)\n'
cargo build --offline --locked --bin py-import-xray
cargo build --offline --locked --release --bin py-import-xray

for profile in debug release; do
  bin_path="$CARGO_TARGET_DIR/$profile/py-import-xray"
  [ -f "$bin_path" ] && [ -x "$bin_path" ] || die "missing executable $profile binary: $bin_path"
done

printf 'verify.sh: [5/5] direct PATH and regular-file replays (release and debug)\n'
for profile in release debug; do
  stage_dir="$WORKDIR/bin-$profile"
  mkdir -p "$stage_dir"
  install -m 0755 "$CARGO_TARGET_DIR/$profile/py-import-xray" "$stage_dir/py-import-xray"

  (
    export PATH="$stage_dir:$PATH"
    hash -r
    resolved="$(command -v py-import-xray)"
    [ "$resolved" = "$stage_dir/py-import-xray" ] \
      || die "PATH resolution mismatch for $profile: got $resolved"

    py-import-xray --version >"$WORKDIR/$profile-ver.out" 2>"$WORKDIR/$profile-ver.err"
    [ "$(cat "$WORKDIR/$profile-ver.out")" = "py-import-xray 0.2.0" ] \
      || die "$profile --version mismatch"
    if [ -s "$WORKDIR/$profile-ver.err" ]; then
      die "$profile --version produced non-empty stderr"
    fi

    py-import-xray report < "$REPO_ROOT/tests/data/a.trace" \
      >"$WORKDIR/$profile-a.out" 2>"$WORKDIR/$profile-a.err"
    cmp -s "$WORKDIR/$profile-a.out" "$REPO_ROOT/tests/data/a.txt" \
      || die "$profile text replay mismatch against tests/data/a.txt"
    if [ -s "$WORKDIR/$profile-a.err" ]; then
      die "$profile text replay produced non-empty stderr"
    fi

    py-import-xray report --json < "$REPO_ROOT/tests/data/b.trace" \
      >"$WORKDIR/$profile-b.out" 2>"$WORKDIR/$profile-b.err"
    cmp -s "$WORKDIR/$profile-b.out" "$REPO_ROOT/tests/data/b.json" \
      || die "$profile JSON replay mismatch against tests/data/b.json"
    if [ -s "$WORKDIR/$profile-b.err" ]; then
      die "$profile JSON replay produced non-empty stderr"
    fi

    py-import-xray report --format cpy3-importtime < "$REPO_ROOT/tests/data/cpy312_sysconfig.trace" \
      >"$WORKDIR/$profile-cpy3.out" 2>"$WORKDIR/$profile-cpy3.err"
    grep -Fq '_sysconfigdata__x86_64-linux-gnu' "$WORKDIR/$profile-cpy3.out" \
      || die "$profile cpy3-importtime replay missing sysconfig module"
    if [ -s "$WORKDIR/$profile-cpy3.err" ]; then
      die "$profile cpy3-importtime replay produced non-empty stderr"
    fi

    py-import-xray diff --json "$REPO_ROOT/tests/data/a.trace" "$REPO_ROOT/tests/data/b.trace" \
      >"$WORKDIR/$profile-diff.out" 2>"$WORKDIR/$profile-diff.err"
    grep -Fq '"delta_self_sum_us":9000' "$WORKDIR/$profile-diff.out" \
      || die "$profile diff replay missing delta_self_sum_us=9000"
    if [ -s "$WORKDIR/$profile-diff.err" ]; then
      die "$profile diff replay produced non-empty stderr"
    fi

    py-import-xray analyze --json < "$REPO_ROOT/tests/data/b.trace" \
      >"$WORKDIR/$profile-analyze.out" 2>"$WORKDIR/$profile-analyze.err"
    grep -Fq '"critical_path":null' "$WORKDIR/$profile-analyze.out" \
      || die "$profile analyze replay missing critical_path=null"
    if [ -s "$WORKDIR/$profile-analyze.err" ]; then
      die "$profile analyze replay produced non-empty stderr"
    fi

    py-import-xray check --max-total-us 1000 < "$REPO_ROOT/tests/data/a.trace" \
      >"$WORKDIR/$profile-chk-pass.out" 2>"$WORKDIR/$profile-chk-pass.err"
    if [ -s "$WORKDIR/$profile-chk-pass.err" ]; then
      die "$profile check pass replay produced non-empty stderr"
    fi

    chk_rc=0
    py-import-xray check --max-total-us 1000 < "$REPO_ROOT/tests/data/b.trace" \
      >"$WORKDIR/$profile-chk-fail.out" 2>"$WORKDIR/$profile-chk-fail.err" || chk_rc=$?
    [ "$chk_rc" -eq 1 ] || die "$profile check fail expected exit 1, got $chk_rc"
    if [ -s "$WORKDIR/$profile-chk-fail.err" ]; then
      die "$profile check fail replay produced non-empty stderr"
    fi

    py-import-xray export --to sarif < "$REPO_ROOT/tests/data/b.trace" \
      >"$WORKDIR/$profile-sarif.out" 2>"$WORKDIR/$profile-sarif.err"
    grep -Fq '"version":"2.1.0"' "$WORKDIR/$profile-sarif.out" \
      || die "$profile sarif replay missing version 2.1.0"
    if [ -s "$WORKDIR/$profile-sarif.err" ]; then
      die "$profile sarif replay produced non-empty stderr"
    fi

    py-import-xray export --to flamegraph-folded < "$REPO_ROOT/tests/data/a.trace" \
      >"$WORKDIR/$profile-folded.out" 2>"$WORKDIR/$profile-folded.err"
    grep -Fq 'cli;cli.render;_accel 120' "$WORKDIR/$profile-folded.out" \
      || die "$profile folded replay missing expected stack"
    if [ -s "$WORKDIR/$profile-folded.err" ]; then
      die "$profile folded replay produced non-empty stderr"
    fi

    py-import-xray export --to svg --title "Sample b.trace import icicle" < "$REPO_ROOT/tests/data/b.trace" \
      >"$WORKDIR/$profile-svg.out" 2>"$WORKDIR/$profile-svg.err"
    cmp -s "$WORKDIR/$profile-svg.out" "$REPO_ROOT/docs/plates/sample-icicle.svg" \
      || die "$profile SVG replay mismatch against docs/plates/sample-icicle.svg"
    if [ -s "$WORKDIR/$profile-svg.err" ]; then
      die "$profile SVG replay produced non-empty stderr"
    fi
  )
  printf 'verify.sh: %s replays passed (v0.1 golden + v0.2 subcommands + sample-icicle.svg)\n' "$profile"
done

if [ "$RUN_BENCH" -eq 1 ]; then
  printf 'verify.sh: [opt-in] running release throughput benchmark (examples/bench.rs)\n'
  cargo run --offline --locked --release --example bench
fi

if [ "$RUN_LIVE_PYTHON" -eq 1 ]; then
  require_cmd python3
  printf 'verify.sh: [opt-in] running live offline python3 -X importtime round-trip\n'
  python3 -I -B -S -X importtime -c 'import json, sysconfig; sysconfig.get_config_vars()' \
    >"$WORKDIR/live-py.stdout" 2>"$WORKDIR/live-py.trace"
  "$CARGO_TARGET_DIR/release/py-import-xray" analyze --json < "$WORKDIR/live-py.trace" \
    >"$WORKDIR/live-py-analyze.out" 2>"$WORKDIR/live-py-analyze.err"
  if [ -s "$WORKDIR/live-py-analyze.err" ]; then
    die "live-python analyze replay produced non-empty stderr"
  fi
  grep -Fq '"schema":"py-import-xray-analyze/1"' "$WORKDIR/live-py-analyze.out" \
    || die "live-python analyze output missing schema"
  printf 'verify.sh: live-python round-trip passed\n'
fi

check_clean_clone "post-check"

read -r POST_LOCK_SHA _ < <(sha256sum -- "$REPO_ROOT/Cargo.lock")
[ "$POST_LOCK_SHA" = "$PRE_LOCK_SHA" ] || die "Cargo.lock changed during verify.sh ($PRE_LOCK_SHA -> $POST_LOCK_SHA)"

if [ "$IS_GIT_REPO" -eq 1 ]; then
  POST_HEAD="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --verify 'HEAD^{commit}')"
  [ "$POST_HEAD" = "$PRE_HEAD" ] || die "HEAD changed during verify.sh ($PRE_HEAD -> $POST_HEAD)"
  printf 'verify.sh: PASS (head=%s, tests=cli:16/16,hygiene:4/4,v02:6suites, replays=2x11, clone=clean)\n' "$POST_HEAD"
else
  snapshot_export_tree "$WORKDIR/post-tree.manifest"
  cmp -s "$WORKDIR/pre-tree.manifest" "$WORKDIR/post-tree.manifest" \
    || die "source tree changed during verify.sh"
  printf 'verify.sh: PASS (head=export, tests=cli:16/16,hygiene:4/4,v02:6suites, replays=2x11, clone=clean)\n'
fi
