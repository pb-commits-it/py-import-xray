#!/usr/bin/env bash
set -euo pipefail
umask 077

export LC_ALL=C
export LANG=C
export TZ=UTC
export CARGO_NET_OFFLINE=true

die() {
  printf 'security.sh: ERROR: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found on PATH: $1"
}

for cmd in git sha256sum mktemp find cp rm awk grep tr wc basename mkdir chmod tee cat; do
  require_cmd "$cmd"
done

require_env_nonempty() {
  local name="$1"
  [ "${!name+x}" = "x" ] || die "required environment variable is unset: $name"
  [ -n "${!name}" ] || die "required environment variable is empty: $name"
}

require_abs_exec_file() {
  local name="$1"
  require_env_nonempty "$name"
  local val="${!name}"
  case "$val" in
    /*) ;;
    *) die "$name must be an absolute path: $val" ;;
  esac
  [ -f "$val" ] || die "$name is not an existing regular file: $val"
  [ -x "$val" ] || die "$name is not executable: $val"
}

require_sha256_pin() {
  local bin_var="$1"
  local pin_var="$2"
  require_env_nonempty "$pin_var"
  local expected="${!pin_var}"
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] \
    || die "$pin_var must be 64 lowercase hex characters"
  local actual
  read -r actual _ < <(sha256sum -- "${!bin_var}")
  [[ "$actual" =~ ^[0-9a-f]{64}$ ]] || die "failed computing SHA-256 for $bin_var"
  [ "$actual" = "$expected" ] \
    || die "$bin_var SHA-256 mismatch (expected $expected, got $actual)"
}

require_oid40_var() {
  local name="$1"
  require_env_nonempty "$name"
  local val="${!name}"
  [[ "$val" =~ ^[0-9a-f]{40}$ ]] \
    || die "$name must be 40 lowercase hex characters"
}

verify_advisory_db_pins() {
  local phase="$1"
  local db_real db_top head_oid tree_oid db_status
  db_real="$(CDPATH='' cd -- "$RUSTSEC_ADVISORY_DB" && pwd -P)"
  db_top="$(git --no-optional-locks --no-replace-objects -C "$RUSTSEC_ADVISORY_DB" rev-parse --show-toplevel 2>/dev/null || true)"
  [ -n "$db_top" ] || die "RUSTSEC_ADVISORY_DB is not a valid git repository ($phase)"
  db_top="$(CDPATH='' cd -- "$db_top" && pwd -P)"
  [ "$db_top" = "$db_real" ] \
    || die "RUSTSEC_ADVISORY_DB ($db_real) does not match its git toplevel ($db_top) ($phase)"
  head_oid="$(git --no-optional-locks --no-replace-objects -C "$RUSTSEC_ADVISORY_DB" rev-parse --verify 'HEAD^{commit}' 2>/dev/null || true)"
  tree_oid="$(git --no-optional-locks --no-replace-objects -C "$RUSTSEC_ADVISORY_DB" rev-parse --verify 'HEAD^{tree}' 2>/dev/null || true)"
  [ "$head_oid" = "$RUSTSEC_ADVISORY_DB_HEAD" ] \
    || die "RUSTSEC_ADVISORY_DB HEAD mismatch ($phase): expected $RUSTSEC_ADVISORY_DB_HEAD, got ${head_oid:-<none>}"
  [ "$tree_oid" = "$RUSTSEC_ADVISORY_DB_TREE" ] \
    || die "RUSTSEC_ADVISORY_DB tree mismatch ($phase): expected $RUSTSEC_ADVISORY_DB_TREE, got ${tree_oid:-<none>}"
  db_status="$(git --no-optional-locks --no-replace-objects -C "$RUSTSEC_ADVISORY_DB" status --porcelain=v1 --untracked-files=all)"
  [ -z "$db_status" ] || die "RUSTSEC_ADVISORY_DB working tree is not clean ($phase)"
}

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd -P)"

GIT_TOP="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --show-toplevel 2>/dev/null || true)"
[ -n "$GIT_TOP" ] || die "not a git repository: $REPO_ROOT"
GIT_TOP="$(CDPATH='' cd -- "$GIT_TOP" && pwd -P)"
[ "$GIT_TOP" = "$REPO_ROOT" ] || die "script parent ($REPO_ROOT) does not match git toplevel ($GIT_TOP)"

for req_file in Cargo.toml Cargo.lock src/main.rs src/lib.rs examples/bench.rs; do
  [ -f "$REPO_ROOT/$req_file" ] || die "missing required file: $req_file"
done

check_clean_clone() {
  local phase="$1"
  local status_out
  if [ -e "$REPO_ROOT/target" ] || [ -L "$REPO_ROOT/target" ]; then
    die "repository contains in-tree target path ($phase): $REPO_ROOT/target"
  fi
  status_out="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" status --porcelain=v1 --untracked-files=all --ignored)"
  [ -z "$status_out" ] || die "repository working tree is not clean ($phase)"
}

check_clean_clone "pre-check"

PRE_HEAD="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --verify 'HEAD^{commit}')"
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

WORKDIR="$(mktemp -d "$TMP_BASE/py-import-xray-security.XXXXXX")"
WORKDIR="$(CDPATH='' cd -- "$WORKDIR" && pwd -P)"
cleanup() {
  chmod -R u+w -- "$WORKDIR" 2>/dev/null || true
  rm -rf -- "$WORKDIR"
}
trap cleanup EXIT

case "$WORKDIR" in
  "$REPO_ROOT"|"$REPO_ROOT"/*)
    die "temporary workdir must reside outside repository root: $WORKDIR"
    ;;
esac

# Validate required external tool and advisory-db environment pins (fail closed).
require_abs_exec_file GITLEAKS_BIN
require_sha256_pin GITLEAKS_BIN GITLEAKS_SHA256

require_abs_exec_file CARGO_AUDIT_BIN
require_sha256_pin CARGO_AUDIT_BIN CARGO_AUDIT_SHA256

require_env_nonempty RUSTSEC_ADVISORY_DB
case "$RUSTSEC_ADVISORY_DB" in
  /*) ;;
  *) die "RUSTSEC_ADVISORY_DB must be an absolute path: $RUSTSEC_ADVISORY_DB" ;;
esac
[ -d "$RUSTSEC_ADVISORY_DB" ] || die "RUSTSEC_ADVISORY_DB is not an existing directory: $RUSTSEC_ADVISORY_DB"
require_oid40_var RUSTSEC_ADVISORY_DB_HEAD
require_oid40_var RUSTSEC_ADVISORY_DB_TREE
verify_advisory_db_pins "pre-check"

# Stage 1: Anti-suppression checks + redacted gitleaks over full --all git history and working tree.
printf 'security.sh: [1/3] redacted gitleaks scan (git --all and working tree)\n'

if [ "${GITLEAKS_CONFIG+x}" = "x" ]; then
  die "GITLEAKS_CONFIG must not be set"
fi
if [ "${GITLEAKS_CONFIG_TOML+x}" = "x" ]; then
  die "GITLEAKS_CONFIG_TOML must not be set"
fi

wt_gl_cfg="$(find "$REPO_ROOT" -path "$REPO_ROOT/.git" -prune -o \( -name '.gitleaks.toml' -o -name '.gitleaksignore' \) -print)"
[ -z "$wt_gl_cfg" ] || die "prohibited gitleaks suppression file in working tree: $wt_gl_cfg"

hist_gl_cfg="$(git --no-optional-locks --no-replace-objects -c core.quotePath=false -C "$REPO_ROOT" log --all --full-history --name-only --pretty=format: | awk -F/ 'NF && ($NF == ".gitleaks.toml" || $NF == ".gitleaksignore") { print; exit }')"
[ -z "$hist_gl_cfg" ] || die "prohibited gitleaks suppression file in git history: $hist_gl_cfg"

is_shallow="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --is-shallow-repository)"
[ "$is_shallow" = "false" ] || die "shallow git clones are not permitted for full-history secret scanning"

ALLOW_RE='gitleaks[:]allow'

while IFS= read -r -d '' file_path; do
  grep_rc=0
  grep -a -i -E -q -- "$ALLOW_RE" "$file_path" || grep_rc=$?
  if [ "$grep_rc" -eq 0 ]; then
    die "prohibited gitleaks allow suppression comment in working tree: $file_path"
  elif [ "$grep_rc" -ne 1 ]; then
    die "error checking working tree for gitleaks allow comments: $file_path"
  fi
done < <(find "$REPO_ROOT" -path "$REPO_ROOT/.git" -prune -o -type f -print0)

while IFS= read -r commit_oid; do
  tree_gl_cfg="$(git --no-optional-locks --no-replace-objects -c core.quotePath=false -C "$REPO_ROOT" ls-tree -r --name-only "$commit_oid" | awk -F/ 'NF && ($NF == ".gitleaks.toml" || $NF == ".gitleaksignore") { print; exit }')"
  [ -z "$tree_gl_cfg" ] || die "prohibited gitleaks suppression file in commit $commit_oid: $tree_gl_cfg"

  grep_rc=0
  git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" grep -a -i -E -q -e "$ALLOW_RE" "$commit_oid" -- || grep_rc=$?
  if [ "$grep_rc" -eq 0 ]; then
    die "prohibited gitleaks allow suppression comment in commit: $commit_oid"
  elif [ "$grep_rc" -ne 1 ]; then
    die "error checking commit $commit_oid for gitleaks allow comments"
  fi
done < <(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-list --all)

parse_gitleaks_commits() {
  local log_file="$1"
  local count
  count="$(awk '
    match($0, /[0-9]+ commits? scanned\.?/) {
      s = substr($0, RSTART, RLENGTH)
      sub(/ commits? scanned\.?$/, "", s)
      print s
      exit
    }
  ' "$log_file")"
  [[ "$count" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$count"
}

parse_gitleaks_bytes() {
  local log_file="$1"
  local bytes
  bytes="$(awk '
    match($0, /scanned ~?[0-9]+ bytes/) {
      s = substr($0, RSTART, RLENGTH)
      sub(/^scanned ~?/, "", s)
      sub(/ bytes$/, "", s)
      print s
      exit
    }
  ' "$log_file")"
  [[ "$bytes" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$bytes"
}

assert_empty_json_array() {
  local json_file="$1"
  local label="$2"
  [ -f "$json_file" ] || die "missing gitleaks JSON report ($label)"
  local compact
  compact="$(tr -d '[:space:]' < "$json_file")"
  [ "$compact" = "[]" ] || die "gitleaks JSON report is not empty array ($label)"
}

TOTAL_COMMITS="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-list --all --count)"
[[ "$TOTAL_COMMITS" =~ ^[0-9]+$ ]] && (( TOTAL_COMMITS >= 1 )) \
  || die "expected at least 1 commit in git history, got: $TOTAL_COMMITS"

# Count commits across --all with non-empty text diff hunks; gitleaks git skips
# zero-hunk commits (such as an empty root baseline commit) in its scanned counter.
EXPECTED_COMMITS="$(git --no-optional-locks --no-replace-objects -c core.quotePath=true -C "$REPO_ROOT" log --all --numstat --format='COMMIT %H' | awk '
  /^COMMIT [0-9a-f]{40,64}$/ { cur = $2; next }
  /^[0-9]+\t[0-9]+\t/ { if (($1 + 0) > 0 || ($2 + 0) > 0) has_hunk[cur] = 1 }
  END { n = 0; for (c in has_hunk) n++; print n }
')"
[[ "$EXPECTED_COMMITS" =~ ^[0-9]+$ ]] && (( EXPECTED_COMMITS >= 1 )) \
  || die "expected at least 1 diff-bearing commit in git history, got: $EXPECTED_COMMITS"

gl_git_rc=0
"$GITLEAKS_BIN" git \
  --log-opts="--all" \
  --redact=100 \
  --ignore-gitleaks-allow \
  --no-banner \
  --no-color \
  --exit-code 1 \
  --report-format json \
  --report-path "$WORKDIR/gitleaks-git.json" \
  "$REPO_ROOT" >"$WORKDIR/gitleaks-git.log" 2>&1 || gl_git_rc=$?

cat "$WORKDIR/gitleaks-git.log"
[ "$gl_git_rc" -eq 0 ] || die "gitleaks git scan failed (exit code $gl_git_rc)"
grep -Fq 'no leaks found' "$WORKDIR/gitleaks-git.log" \
  || die "gitleaks git scan log missing 'no leaks found'"
if grep -Eq 'scanned ~?0 bytes' "$WORKDIR/gitleaks-git.log"; then
  die "gitleaks git scan reported zero bytes scanned"
fi

GL_GIT_COMMITS="$(parse_gitleaks_commits "$WORKDIR/gitleaks-git.log")" \
  || die "failed parsing commit count from gitleaks git log"
(( GL_GIT_COMMITS >= 1 && GL_GIT_COMMITS >= EXPECTED_COMMITS )) \
  || die "gitleaks git scanned $GL_GIT_COMMITS commits, expected >= $EXPECTED_COMMITS diff-bearing commits (of $TOTAL_COMMITS total)"

GL_GIT_BYTES="$(parse_gitleaks_bytes "$WORKDIR/gitleaks-git.log")" \
  || die "failed parsing scanned bytes from gitleaks git log"
(( GL_GIT_BYTES > 0 )) || die "gitleaks git scanned zero bytes"

assert_empty_json_array "$WORKDIR/gitleaks-git.json" "git"
printf 'security.sh: gitleaks git PASS (scanned=%s diff-bearing commits of %s total, bytes=%s)\n' \
  "$GL_GIT_COMMITS" "$TOTAL_COMMITS" "$GL_GIT_BYTES"

# Copy non-.git working tree entries into isolated temp directory for dir scan.
mkdir -p "$WORKDIR/wt"
while IFS= read -r -d '' entry; do
  base="$(basename -- "$entry")"
  [ "$base" = ".git" ] && continue
  cp -a -- "$entry" "$WORKDIR/wt/"
done < <(find "$REPO_ROOT" -mindepth 1 -maxdepth 1 -print0)

wt_file_count=0
wt_total_bytes=0
while IFS= read -r -d '' wt_file; do
  wt_file_count=$((wt_file_count + 1))
  file_bytes="$(wc -c < "$wt_file")"
  wt_total_bytes=$((wt_total_bytes + file_bytes))
done < <(find "$WORKDIR/wt" -type f -print0)

(( wt_file_count >= 1 )) || die "copied working tree has no regular files"
(( wt_total_bytes > 0 )) || die "copied working tree has zero total bytes"

gl_dir_rc=0
"$GITLEAKS_BIN" dir \
  --redact=100 \
  --ignore-gitleaks-allow \
  --no-banner \
  --no-color \
  --exit-code 1 \
  --report-format json \
  --report-path "$WORKDIR/gitleaks-dir.json" \
  "$WORKDIR/wt" >"$WORKDIR/gitleaks-dir.log" 2>&1 || gl_dir_rc=$?

cat "$WORKDIR/gitleaks-dir.log"
[ "$gl_dir_rc" -eq 0 ] || die "gitleaks dir scan failed (exit code $gl_dir_rc)"
grep -Fq 'no leaks found' "$WORKDIR/gitleaks-dir.log" \
  || die "gitleaks dir scan log missing 'no leaks found'"
if grep -Eq 'scanned ~?0 bytes' "$WORKDIR/gitleaks-dir.log"; then
  die "gitleaks dir scan reported zero bytes scanned"
fi

GL_DIR_BYTES="$(parse_gitleaks_bytes "$WORKDIR/gitleaks-dir.log")" \
  || die "failed parsing scanned bytes from gitleaks dir log"
(( GL_DIR_BYTES > 0 )) || die "gitleaks dir scanned zero bytes"

assert_empty_json_array "$WORKDIR/gitleaks-dir.json" "dir"
printf 'security.sh: gitleaks dir PASS (files=%s, wt_bytes=%s, scanned_bytes=%s)\n' \
  "$wt_file_count" "$wt_total_bytes" "$GL_DIR_BYTES"

# Stage 2: Offline zero-external-dependency and safety-boundary invariants.
printf 'security.sh: [2/3] zero-dependency and safety-boundary invariants\n'

PKG_VERSION="$(awk '
  /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
  /^[[:space:]]*\[[[:space:]]*package[[:space:]]*\][[:space:]]*(#.*)?$/ { in_pkg = 1; next }
  /^[[:space:]]*\[/ { in_pkg = 0; next }
  in_pkg && /^[[:space:]]*version[[:space:]]*=[[:space:]]*"[^"]+"[[:space:]]*(#.*)?$/ {
    val = $0
    sub(/^[^"]*"/, "", val)
    sub(/".*$/, "", val)
    print val
    count++
  }
  END { if (count != 1) exit 1 }
' "$REPO_ROOT/Cargo.toml")" || die "failed extracting unique [package] version from Cargo.toml"
[[ "$PKG_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
  || die "unexpected [package] version in Cargo.toml: $PKG_VERSION"

awk -v want_ver="$PKG_VERSION" '
  /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
  /^[[:space:]]*\[\[[[:space:]]*package[[:space:]]*\]\][[:space:]]*(#.*)?$/ {
    pkg_count++
    in_pkg = 1
    next
  }
  /^[[:space:]]*\[/ {
    other_tables++
    in_pkg = 0
    next
  }
  /^[[:space:]]*(source|checksum|dependencies)[[:space:]]*=/ {
    bad_fields++
    next
  }
  in_pkg && /^[[:space:]]*name[[:space:]]*=[[:space:]]*"py-import-xray"[[:space:]]*(#.*)?$/ {
    name_ok++
    next
  }
  in_pkg && /^[[:space:]]*name[[:space:]]*=/ {
    bad_fields++
    next
  }
  in_pkg && /^[[:space:]]*version[[:space:]]*=[[:space:]]*"[^"]+"[[:space:]]*(#.*)?$/ {
    val = $0
    sub(/^[^"]*"/, "", val)
    sub(/".*$/, "", val)
    if (val == want_ver) {
      ver_ok++
    } else {
      bad_fields++
    }
    next
  }
  in_pkg && /^[[:space:]]*version[[:space:]]*=/ {
    bad_fields++
    next
  }
  END {
    if (pkg_count != 1 || name_ok != 1 || ver_ok != 1 || other_tables != 0 || bad_fields != 0) {
      exit 1
    }
  }
' "$REPO_ROOT/Cargo.lock" || die "Cargo.lock failed single-root-package zero-dependency invariant (expected version $PKG_VERSION)"

awk '
  /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
  /^[[:space:]]*\[[[:space:]]*package[[:space:]]*\][[:space:]]*(#.*)?$/ {
    pkg_hdr++
    in_pkg = 1
    next
  }
  /^[[:space:]]*\[/ {
    in_pkg = 0
    if ($0 ~ /^[[:space:]]*\[[[:space:]]*((dev|build)-)?dependencies([[:space:]]*\.|[[:space:]]*\]|[[:space:]])/ ||
        $0 ~ /^[[:space:]]*\[[[:space:]]*target\.[^]]*\.((dev|build)-)?dependencies([[:space:]]*\.|[[:space:]]*\]|[[:space:]])/ ||
        $0 ~ /^[[:space:]]*\[[[:space:]]*(patch|replace|workspace)([[:space:]]*\.|[[:space:]]*\]|[[:space:]])/) {
      forbidden++
    }
    next
  }
  /(^|[[:space:].])((dev|build)-)?dependencies[[:space:]]*=/ {
    forbidden++
    next
  }
  /(^|[[:space:].])build[[:space:]]*=/ {
    forbidden++
    next
  }
  in_pkg && /^[[:space:]]*name[[:space:]]*=[[:space:]]*"py-import-xray"[[:space:]]*(#.*)?$/ {
    name_ok++
    next
  }
  in_pkg && /^[[:space:]]*name[[:space:]]*=/ {
    forbidden++
    next
  }
  in_pkg && /^[[:space:]]*publish[[:space:]]*=[[:space:]]*false[[:space:]]*(#.*)?$/ {
    publish_ok++
    next
  }
  in_pkg && /^[[:space:]]*publish[[:space:]]*=/ {
    forbidden++
    next
  }
  END {
    if (pkg_hdr != 1 || name_ok != 1 || publish_ok != 1 || forbidden != 0) {
      exit 1
    }
  }
' "$REPO_ROOT/Cargo.toml" || die "Cargo.toml failed zero-dependency / publish=false invariant"

build_rs_found="$(find "$REPO_ROOT" -path "$REPO_ROOT/.git" -prune -o -name 'build.rs' -print)"
[ -z "$build_rs_found" ] || die "prohibited build.rs present: $build_rs_found"

for crate_root in src/main.rs src/lib.rs examples/bench.rs; do
  awk '
    /^[[:space:]]*$/ { next }
    /^[[:space:]]*\/\// { next }
    /^#!\[forbid\(unsafe_code\)\]$/ { found = 1; exit 0 }
    /^#!\[/ { next }
    { exit 1 }
    END { if (!found) exit 1 }
  ' "$REPO_ROOT/$crate_root" || die "$crate_root missing crate-root #![forbid(unsafe_code)]"
done

rs_count=0
while IFS= read -r -d '' rs_file; do
  rs_count=$((rs_count + 1))

  grep_rc=0
  grep -E -q '(allow|warn)[[:space:]]*\([[:space:]]*unsafe_code[[:space:]]*\)' "$rs_file" || grep_rc=$?
  if [ "$grep_rc" -eq 0 ]; then
    die "prohibited allow/warn(unsafe_code) in $rs_file"
  elif [ "$grep_rc" -ne 1 ]; then
    die "error checking unsafe_code lint attributes in $rs_file"
  fi

  grep_rc=0
  grep -E -q '(^|[^[:alnum:]_])unsafe([^[:alnum:]_]|$)' "$rs_file" || grep_rc=$?
  if [ "$grep_rc" -eq 0 ]; then
    die "prohibited unsafe keyword in $rs_file"
  elif [ "$grep_rc" -ne 1 ]; then
    die "error checking unsafe keyword in $rs_file"
  fi
done < <(find "$REPO_ROOT/src" "$REPO_ROOT/examples" -type f -name '*.rs' -print0)

(( rs_count >= 1 )) || die "no Rust source files found under src/ or examples/"
printf 'security.sh: invariants PASS (Cargo.lock=1 root pkg v%s, Cargo.toml=0 deps/publish=false, build.rs=none, rs=%s forbid(unsafe_code))\n' \
  "$PKG_VERSION" "$rs_count"

# Stage 3: Pinned offline cargo-audit against read-only RustSec advisory-db snapshot.
printf 'security.sh: [3/3] pinned offline cargo-audit\n'
verify_advisory_db_pins "pre-audit"

CARGO_NET_OFFLINE=true "$CARGO_AUDIT_BIN" audit \
  --no-fetch \
  --no-yanked \
  --db "$RUSTSEC_ADVISORY_DB" \
  --file "$REPO_ROOT/Cargo.lock" \
  --deny warnings \
  --color never 2>&1 | tee "$WORKDIR/cargo-audit.log"

grep -Eq 'Loaded [1-9][0-9]* security advisories' "$WORKDIR/cargo-audit.log" \
  || die "cargo-audit output did not confirm non-zero loaded security advisories"

verify_advisory_db_pins "post-audit"
check_clean_clone "post-check"

POST_HEAD="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --verify 'HEAD^{commit}')"
read -r POST_LOCK_SHA _ < <(sha256sum -- "$REPO_ROOT/Cargo.lock")
[ "$POST_HEAD" = "$PRE_HEAD" ] || die "HEAD changed during security.sh ($PRE_HEAD -> $POST_HEAD)"
[ "$POST_LOCK_SHA" = "$PRE_LOCK_SHA" ] || die "Cargo.lock changed during security.sh ($PRE_LOCK_SHA -> $POST_LOCK_SHA)"

printf 'security.sh: PASS (head=%s, advisory_db=%s, clone=clean)\n' "$POST_HEAD" "$RUSTSEC_ADVISORY_DB_HEAD"
