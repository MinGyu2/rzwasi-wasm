#!/usr/bin/env bash
# Builds, checks and publishes dist/ from github.com/IndAlok/rzwasi.
# See README.md for the contract behind every option and exit code.
set -euo pipefail
IFS=$'\n\t'
umask 022

usage() {
  cat <<'USAGE'
Usage: ./update-rzwasi.sh [options]

Target
  --ref <branch|tag|commit>   Build this ref instead of the remote's HEAD branch.
                              Qualified names (refs/tags/x) and full 40-digit
                              commit ids are accepted; ambiguous names are not.
  --rizin-version <X.Y.Z>     Build this Rizin release instead of the one named
                              in rzwasi's VERSION file.
  --jsdec                     Include the experimental jsdec decompiler (pdd).

Build
  --no-opt                    Skip only the additional wasm-opt -Oz pass.
  --force                     Rebuild and retest even if dist is current.
  --skip-smoke-test           Diagnostic build in .unverified/; never touches dist.

Other
  --check                     Read-only comparison. Not with --force or
                              --skip-smoke-test.
  -h, --help                  Show this text.

Exit codes
   0 success or current        2 usage                 3 unsafe project root
   4 missing prerequisite      5 network or ref        6 lock timeout
   7 checkout not usable       8 build failed          9 tests failed
  10 --check found drift      11 internal error       12 publishing failed
  13 confinement unavailable  14 upstream changed     15 ref moved during run
 129/130/143 interrupted
USAGE
}

die() {
  local code=$1
  shift
  printf 'error: %s\n' "$*" >&2
  exit "$code"
}

MODE=update REF='' RIZIN_VERSION='' FORCE=0 SKIP=0 RUN_ID=''
ARGS=()

parse_args() {
  local seen=' ' name
  while (($#)); do
    name=$1
    case $name in
      -h | --help) usage && exit 0 ;;
      --ref | --rizin-version)
        [[ $# -ge 2 && -n $2 && $2 != -* ]] || die 2 "$name needs a value"
        ;;
      --jsdec | --no-opt | --force | --skip-smoke-test | --check) ;;
      *) die 2 "unknown argument: $name (see --help)" ;;
    esac
    [[ $seen != *" $name "* ]] || die 2 "$name given twice"
    seen+="$name "
    case $name in
      --ref) REF=$2 && ARGS+=("--ref=$2") && shift ;;
      --rizin-version) RIZIN_VERSION=$2 && ARGS+=("--rizin-version=$2") && shift ;;
      --force) FORCE=1 && ARGS+=("$name") ;;
      --skip-smoke-test) SKIP=1 && ARGS+=("$name") ;;
      --check) MODE=check ;;
      *) ARGS+=("$name") ;;
    esac
    shift
  done
  if [[ $MODE == check ]] && ((FORCE || SKIP)); then
    die 2 "--check cannot be combined with --force or --skip-smoke-test"
  fi
  if [[ -n $RIZIN_VERSION && ! $RIZIN_VERSION =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    die 2 "--rizin-version must be X.Y.Z without a leading v, got '$RIZIN_VERSION'"
  fi
  if [[ -n $REF && ! $REF =~ ^[A-Za-z0-9][A-Za-z0-9._/@+-]*$ ]]; then
    die 2 "--ref is not a branch, tag or full commit id: '$REF'"
  fi
}

# Prints why the sandbox could not confine a project at this physical path.
location_problem() {
  case $1/ in
    /tmp/* | /build/* | /proc/* | /dev/* | /etc/* | /usr/* | /bin/* | /sbin/* | /lib/* | /lib32/* | /lib64/* | /opt/* | /nix/store/*)
      echo 'the sandbox mounts its own files there'
      ;;
    /*/*/) [[ $1 != *[[:space:][:cntrl:]:\'\"\\\$\`]* ]] || echo 'the path has spaces, colons, quotes, backslashes or dollar signs' ;;
    *) echo 'it is the file system root or directly below it' ;;
  esac
}

check_root() {
  PROJECT_ROOT=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
  [[ ! -L ${BASH_SOURCE[0]} ]] || die 3 "refusing to run through a symlink"
  [[ -O $PROJECT_ROOT ]] || die 3 "$PROJECT_ROOT is not owned by the current user"
  local name problem
  problem=$(location_problem "$PROJECT_ROOT")
  [[ -z $problem ]] || die 3 "refusing to run in $PROJECT_ROOT: $problem; move the checkout, for example below your home directory"
  # A stray copy of this script must not treat some other directory as its project.
  for name in LICENSE COPYING scripts/lib/sandbox.sh scripts/pipeline.py scripts/rzp/config.py locks/toolchain.json locks/abi.json \
    patches js/index.mjs examples tests; do
    [[ -e $PROJECT_ROOT/$name ]] || die 3 "$PROJECT_ROOT is not a complete rzwasi-wasm checkout: $name is missing"
  done
  for name in scripts scripts/lib scripts/lib/sandbox.sh scripts/pipeline.py patches locks js tests examples \
    dist rzwasi sources .cache .tmp .emsdk .unverified .dist.journal.json; do
    [[ ! -L $PROJECT_ROOT/$name ]] || die 3 "$PROJECT_ROOT/$name is a symlink"
  done
  readonly PROJECT_ROOT
}

find_browser() {
  local name where
  for name in firefox firefox-esr chromium chromium-browser google-chrome-stable; do
    where=$(command -v -- "$name") || continue
    RZWASI_BROWSER=$(readlink -f -- "$where")
    export RZWASI_BROWSER
    return
  done
}

CHILD=''
# Removes only what this invocation created. A journal that names this run means
# a promotion may be half done; then everything stays for recovery.
cleanup() {
  [[ -n $RUN_ID ]] || return 0
  if [[ -f $PROJECT_ROOT/.dist.journal.json ]] && grep -qF -- "$RUN_ID" "$PROJECT_ROOT/.dist.journal.json"; then
    printf 'note: interrupted promotion; the next normal run recovers it\n' >&2
  else
    remove_tree "$PROJECT_ROOT/.dist.staging-$RUN_ID"
  fi
  remove_tree "$PROJECT_ROOT/.tmp/run-$RUN_ID"
}

remove_tree() {
  [[ -d $1 && ! -L $1 ]] || return 0
  chmod -R u+rwX -- "$1" 2>/dev/null || true
  rm -rf --one-file-system -- "$1"
}

on_signal() {
  trap '' HUP INT TERM
  if [[ -n $CHILD ]]; then
    kill -TERM "$CHILD" 2>/dev/null || true # the sandbox dies with bwrap
    wait "$CHILD" 2>/dev/null || true
  fi
  exit "$1" # runs cleanup through the EXIT trap
}

# Child statuses never leak through unless they are part of our contract.
finish() {
  case $1 in
    0 | [2-9] | 1[1-5]) return "$1" ;;
    10) [[ $MODE == check ]] && return 10 || return 11 ;;
    *) return 11 ;;
  esac
}

run_pipeline() { # <ro|rw> <run-dir|-> <mode> [args...]
  local mode=$1 run=$2 status=0
  shift 2
  RZ_SANDBOX_PASS=$'RZWASI_BROWSER\nRZWASI_LOCK_TIMEOUT' rz_sandbox "$mode" net "$run" -- python3 -I -B "$PROJECT_ROOT/scripts/pipeline.py" "$@" &
  CHILD=$!
  wait "$CHILD" || status=$?
  CHILD=''
  finish "$status"
}

main() {
  local entry=${RZWASI_ENTRY:-}
  parse_args "$@"
  check_root
  # shellcheck source=scripts/lib/sandbox.sh
  source "$PROJECT_ROOT/scripts/lib/sandbox.sh"
  command -v python3 >/dev/null || die 4 "python3 is not available"
  rz_sandbox_available || die 13 "bubblewrap with user namespaces is required to confine this run; nothing was executed"
  trap 'on_signal 129' HUP
  trap 'on_signal 130' INT
  trap 'on_signal 143' TERM
  find_browser
  if [[ $MODE == check ]]; then
    run_pipeline ro - check "${ARGS[@]}"
    return
  fi
  if [[ $entry == bootstrap ]]; then
    MODE=bootstrap
  else
    # Every rejection that can happen without writing happens here.
    run_pipeline ro - preflight "${ARGS[@]}"
  fi
  RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)-$$
  trap cleanup EXIT
  local run=$PROJECT_ROOT/.tmp/run-$RUN_ID
  mkdir -p -- "$PROJECT_ROOT/.tmp"
  mkdir -m 700 -- "$run" "$run/home" "$run/tmp"
  mkdir -m 700 -- "$run/home/.run" "$run/home/.cache"
  if [[ $MODE == bootstrap ]]; then
    RZ_SANDBOX_SDK_WRITABLE=1 run_pipeline rw "$run" bootstrap --run-dir="$run"
    run_pipeline ro - toolchain
    return
  fi
  run_pipeline rw "$run" "$MODE" --run-dir="$run" "${ARGS[@]}"
}

main "$@"
