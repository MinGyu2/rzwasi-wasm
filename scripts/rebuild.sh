#!/usr/bin/env bash
# Builds rizin.js and rizin.wasm from this source package, without network access.
#
#   ./rebuild.sh <empty-work-dir> <output-dir>
#
# Needs on PATH: emcc 3.1.50, meson, ninja, python3, git, a native C compiler.
# The official pipeline runs this very script, so the package is exercised by
# every release. Paths are compiled into assertion messages: for a bit-identical
# result unpack the package to /build/package and use /build/work as work dir.
set -euo pipefail
export LC_ALL=C.UTF-8 PYTHONDONTWRITEBYTECODE=1

package=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
[[ $# -eq 2 ]] || { echo "usage: rebuild.sh <empty-work-dir> <output-dir>" >&2; exit 2; }
mkdir -p -- "$1" "$2"
work=$(cd -P -- "$1" && pwd -P)
out=$(cd -P -- "$2" && pwd -P)
[[ -z $(ls -A -- "$work") ]] || { echo "rebuild.sh: $work is not empty" >&2; exit 2; }

RIZIN_VERSION='' JSDEC='' JSDEC_VERSION='' EMSCRIPTEN_VERSION=''
while IFS='=' read -r key value; do
  case $key in
    RIZIN_VERSION | JSDEC | JSDEC_VERSION | EMSCRIPTEN_VERSION) printf -v "$key" '%s' "$value" ;;
    SOURCE_DATE_EPOCH) export SOURCE_DATE_EPOCH=$value ;;
  esac
done <"$package/BUILD-SETTINGS.env"

emcc_version=$(emcc --version)
[[ $emcc_version == *" $EMSCRIPTEN_VERSION"* ]] || {
  echo "rebuild.sh: need Emscripten $EMSCRIPTEN_VERSION, found: ${emcc_version%%$'\n'*}" >&2
  exit 1
}

tree=$work/rzwasi
cp -a -- "$package/sources/rzwasi" "$tree"
for patch in "$package"/packaging/patches/*.patch; do
  (cd "$tree" && GIT_CEILING_DIRECTORIES=$work git apply --verbose "$patch")
done

# build.sh reuses a source directory that has .git. A detached HEAD without
# objects is enough for it, and embeds the real commit in Rizin's version text.
adopt() { # <name> <destination>
  cp -a -- "$package/sources/$1" "$2"
  git init --quiet --template= "$2"
  cp -- "$package/sources/$1.commit" "$2/.git/HEAD"
}
adopt rizin "$tree/.rizin-src"
if [[ $JSDEC == 1 ]]; then adopt jsdec "$tree/.jsdec-src"; fi

export ENABLE_JSDEC=$JSDEC
if [[ -n $JSDEC_VERSION ]]; then export JSDEC_VERSION; else unset JSDEC_VERSION; fi
(cd "$tree" && bash ./build.sh -v "$RIZIN_VERSION" -o "$tree/dist" -j "${BUILD_JOBS:-$(nproc)}")

cp -- "$tree/dist/rizin.js" "$tree/dist/rizin.wasm" "$tree/dist/VERSION" "$out/"
