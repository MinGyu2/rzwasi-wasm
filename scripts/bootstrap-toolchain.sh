#!/usr/bin/env bash
# Explicitly installs the pinned toolchain into .emsdk/ (about 1.2 GB unpacked).
# Nothing outside the project is written; see locks/toolchain.json for the pins.
set -euo pipefail
[[ $# -eq 0 ]] || { echo "usage: scripts/bootstrap-toolchain.sh" >&2; exit 2; }
root=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
RZWASI_ENTRY=bootstrap exec "$root/update-rzwasi.sh"
