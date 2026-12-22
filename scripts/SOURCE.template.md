# Source code and rebuilding

`rizin.js` and `rizin.wasm` were built from

- rzwasi @RZWASI_COMMIT@ (@REPOSITORY@)
- Rizin @RIZIN_VERSION@, commit @RIZIN_COMMIT@ (https://github.com/rizinorg/rizin), built with `-Duse_gpl=false`
- Emscripten @EMSCRIPTEN_VERSION@

The complete corresponding source for exactly these files is one archive:

    @ARCHIVE@

Its SHA-256 and size are in `manifest.json` under `source_package`. The path is
relative to the project that holds `dist/`; the archive is not part of `dist/`.

It contains the upstream sources, every bundled dependency at its pinned
revision, the sources of the Emscripten system libraries that are linked in, all
patches (including `0003-disable-gpl-plugins.patch` which applies `-Duse_gpl=false`),
the repository `LICENSE`, build scripts and lock files, the effective settings,
the final link command and a diff of the Rizin tree as it was compiled.

## If you distribute these files

Offer the archive next to them: same place, same access, at no further charge,
for as long as the binaries are offered (for example, deploy both `dist/` and
`sources/` under the same prefix):

    /rzwasi/
    ├── dist/
    │   ├── rizin.wasm
    │   ├── rizin.js
    │   ├── index.mjs
    │   ├── LICENSE
    │   ├── RIZIN_LICENSE
    │   ├── THIRD_PARTY_LICENSES.txt
    │   ├── SOURCE.md
    │   ├── manifest.json
    │   └── licenses/
    └── sources/
        └── @ARCHIVE_BASENAME@

Replace the archive whenever `dist/` is rebuilt. A link to the upstream
repositories is not a substitute, because the build applies local patches and
pinned dependencies. Keep `LICENSE`, `RIZIN_LICENSE`, `THIRD_PARTY_LICENSES.txt`
and `licenses/` with the binaries.

The release pipeline blocks publishing unless `manifest.json` records
`licensing.release_ready === true` and `licensing.unresolved.length === 0`.
Deployment pipelines should enforce the same check before uploading `dist/`.

## Rebuilding

With Emscripten @EMSCRIPTEN_VERSION@, Meson, Ninja, Python 3, Git and a native C
compiler on PATH, without network access:

    tar -xf rzwasi-wasm-source-*.tar.xz
    ./rzwasi-wasm-source-*/rebuild.sh ./work ./out

This produces the engine before the optional size pass. `optimization` in
`manifest.json` says whether `wasm-opt` was applied afterwards and with which
arguments; wasm-opt is part of the same Emscripten SDK.

## Commercial or closed web services and modified libraries

Under LGPL-3.0 Section 4 (and LGPL-2.1 Section 6 for `libmspack` and
`librz/hash/algorithms/sm3`), combining this engine with a commercial or closed
web application requires that you:

- display the LGPL/third-party license notices (`LICENSE`, `RIZIN_LICENSE`,
  `THIRD_PARTY_LICENSES.txt`, `licenses/`),
- offer the corresponding source archive above (including any modifications you
  make to the library) at no further charge,
- preserve the ability for users to replace or relink the library with a
  modified version (`index.mjs` loads any engine keeping the exports listed in
  `build-info.mjs`, and `initRzwasi({ wasmUrl })` accepts a replacement URL;
  nothing checks signatures or hashes at run time), and
- do not forbid reverse engineering in your terms where needed to debug
  modifications to the LGPL library.

To rebuild a modified engine, edit `sources/`, run `rebuild.sh`, and replace
`rizin.js` and `rizin.wasm`.
