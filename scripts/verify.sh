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

for cmd in cargo rustc cmp sha256sum mktemp install awk grep tee mkdir rm chmod find sort; do
  require_cmd "$cmd"
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"

IS_GIT_REPO=0
if [ -e "$REPO_ROOT/.git" ] || [ -L "$REPO_ROOT/.git" ]; then
  require_cmd git
  GIT_TOP="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --show-toplevel 2>/dev/null || true)"
  [ -n "$GIT_TOP" ] || die "not a git repository: $REPO_ROOT"
  GIT_TOP="$(cd "$GIT_TOP" && pwd -P)"
  [ "$GIT_TOP" = "$REPO_ROOT" ] || die "script parent ($REPO_ROOT) does not match git toplevel ($GIT_TOP)"
  IS_GIT_REPO=1
fi

for req_file in \
  Cargo.toml \
  Cargo.lock \
  LICENSE \
  tests/data/a.trace \
  tests/data/a.txt \
  tests/data/a.json \
  tests/data/b.trace \
  tests/data/b.txt \
  tests/data/b.json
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
    cd "$REPO_ROOT"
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
TMP_BASE="$(cd "$TMP_BASE" && pwd -P)"
case "$TMP_BASE" in
  "$REPO_ROOT"|"$REPO_ROOT"/*)
    die "TMPDIR must reside outside repository root: $TMP_BASE"
    ;;
esac

WORKDIR="$(mktemp -d "$TMP_BASE/py-import-xray-verify.XXXXXX")"
WORKDIR="$(cd "$WORKDIR" && pwd -P)"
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

cd "$REPO_ROOT"

printf 'verify.sh: [1/5] cargo fmt --check\n'
cargo fmt --check

printf 'verify.sh: [2/5] cargo clippy --offline --locked --all-targets -- -D warnings\n'
cargo clippy --offline --locked --all-targets -- -D warnings

printf 'verify.sh: [3/5] cargo test --offline --locked\n'
cargo test --offline --locked 2>&1 | tee "$WORKDIR/cargo-test.log"

awk '
  /^[[:space:]]*Running / {
    in_cli = (index($0, "Running tests/cli.rs (") > 0)
    if (in_cli) seen_cli_hdr = 1
    in_hygiene = (index($0, "Running tests/release_hygiene.rs (") > 0)
    if (in_hygiene) seen_hygiene_hdr = 1
    next
  }
  /^test result:/ {
    if ($0 !~ /^test result: ok\. [0-9]+ passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;/) {
      bad_result = 1
    }
    if (in_cli && $0 ~ /^test result: ok\. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;/) {
      cli_passed_16 = 1
    }
    if (in_hygiene && $0 ~ /^test result: ok\. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;/) {
      hygiene_passed_4 = 1
    }
    in_cli = 0
    in_hygiene = 0
  }
  END {
    if (!seen_cli_hdr || !cli_passed_16 || !seen_hygiene_hdr || !hygiene_passed_4 || bad_result) exit 1
  }
' "$WORKDIR/cargo-test.log" \
  || die "cargo test did not prove tests/cli.rs (16/16) and tests/release_hygiene.rs (4/4) passed with 0 failed and 0 ignored"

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

    py-import-xray report < "$REPO_ROOT/tests/data/a.trace" \
      >"$WORKDIR/$profile-a.out" 2>"$WORKDIR/$profile-a.err"
    cmp -s "$WORKDIR/$profile-a.out" "$REPO_ROOT/tests/data/a.txt" \
      || die "$profile text replay mismatch against tests/data/a.txt"
    [ ! -s "$WORKDIR/$profile-a.err" ] \
      || die "$profile text replay produced non-empty stderr"

    py-import-xray report --json < "$REPO_ROOT/tests/data/b.trace" \
      >"$WORKDIR/$profile-b.out" 2>"$WORKDIR/$profile-b.err"
    cmp -s "$WORKDIR/$profile-b.out" "$REPO_ROOT/tests/data/b.json" \
      || die "$profile JSON replay mismatch against tests/data/b.json"
    [ ! -s "$WORKDIR/$profile-b.err" ] \
      || die "$profile JSON replay produced non-empty stderr"
  )
  printf 'verify.sh: %s replays passed (a.trace == a.txt, b.trace == b.json, empty stderr)\n' "$profile"
done

check_clean_clone "post-check"

read -r POST_LOCK_SHA _ < <(sha256sum -- "$REPO_ROOT/Cargo.lock")
[ "$POST_LOCK_SHA" = "$PRE_LOCK_SHA" ] || die "Cargo.lock changed during verify.sh ($PRE_LOCK_SHA -> $POST_LOCK_SHA)"

if [ "$IS_GIT_REPO" -eq 1 ]; then
  POST_HEAD="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --verify 'HEAD^{commit}')"
  [ "$POST_HEAD" = "$PRE_HEAD" ] || die "HEAD changed during verify.sh ($PRE_HEAD -> $POST_HEAD)"
  printf 'verify.sh: PASS (head=%s, tests=cli:16/16,hygiene:4/4, replays=2x2, clone=clean)\n' "$POST_HEAD"
else
  snapshot_export_tree "$WORKDIR/post-tree.manifest"
  cmp -s "$WORKDIR/pre-tree.manifest" "$WORKDIR/post-tree.manifest" \
    || die "source tree changed during verify.sh"
  printf 'verify.sh: PASS (head=export, tests=cli:16/16,hygiene:4/4, replays=2x2, clone=clean)\n'
fi
