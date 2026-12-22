# Source code and rebuilding

`rizin.js` and `rizin.wasm` were built from

- rzwasi @RZWASI_COMMIT@ (@REPOSITORY@)
- Rizin @RIZIN_VERSION@, commit @RIZIN_COMMIT@ (https://github.com/rizinorg/rizin)
- Emscripten @EMSCRIPTEN_VERSION@

The complete corresponding source for exactly these files is one archive:

    @ARCHIVE@

Its SHA-256 and size are in `manifest.json` under `source_package`. The path is
relative to the project that holds `dist/`; the archive is not part of `dist/`.

It contains the upstream sources, every bundled dependency at its pinned
revision, the sources of the Emscripten system libraries that are linked in, all
patches, the build scripts and lock files, the effective settings, the final
link command and a diff of the Rizin tree as it was compiled.

## If you distribute these files

Offer the archive next to them: same place, same access, at no further charge,
for as long as the binaries are offered. A link to the upstream repositories is
not a substitute, because the build applies local patches and pinned
dependencies. Keep `LICENSE`, `RIZIN_LICENSE`, `THIRD_PARTY_LICENSES.txt` and
`licenses/` with the binaries. `manifest.json` lists unresolved licensing
problems under `licensing.unresolved`; while there are any, do not distribute.

## Rebuilding

With Emscripten @EMSCRIPTEN_VERSION@, Meson, Ninja, Python 3, Git and a native C
compiler on PATH, without network access:

    tar -xf rzwasi-wasm-source-*.tar.xz
    ./rzwasi-wasm-source-*/rebuild.sh ./work ./out

This produces the engine before the optional size pass. `optimization` in
`manifest.json` says whether `wasm-opt` was applied afterwards and with which
arguments; wasm-opt is part of the same Emscripten SDK.

## Using a modified library

The LGPL parts can be changed and relinked with the archive above: edit
`sources/`, run `rebuild.sh`, and replace `rizin.js` and `rizin.wasm`.
`index.mjs` loads any engine that keeps the exports listed in `build-info.mjs`,
and `initRzwasi({ wasmUrl })` can point to a replacement file. Nothing checks
signatures or hashes at run time, so a modified engine is not locked out.
