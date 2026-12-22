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
    │   ├── MODIFICATIONS.md
    │   ├── manifest.json
    │   └── licenses/
    └── sources/
        └── @ARCHIVE_BASENAME@

Replace the archive whenever `dist/` is rebuilt. A link to the upstream
repositories is not a substitute, because the build applies local patches and
pinned dependencies. Keep `LICENSE`, `RIZIN_LICENSE`, `THIRD_PARTY_LICENSES.txt`,
`MODIFICATIONS.md` and `licenses/` with the binaries, and link to them and to the
archive from a place your users can find.

`rizin.wasm` also contains libmspack, which is under LGPL-2.1-only. The archive
holds it on its own, not combined with other code, in
`sources/rizin/subprojects/libmspack`.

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
  modified version, and tell them how (see below), and
- do not forbid modification of the library, or reverse engineering needed to
  debug such modifications, in your terms.

## Replacing the engine

1. Unpack the archive, edit `sources/` and run `rebuild.sh` as shown above.
2. Host the new `rizin.js` and `rizin.wasm` together. Another origin has to allow
   CORS and serve `rizin.js` with a JavaScript MIME type.
3. Load them with `initRzwasi({ glueUrl: 'https://example.org/own/rizin.js' })`,
   or put them in place of the files in `dist/`.

`index.mjs` accepts every engine that keeps the exports listed in
`build-info.mjs`. Nothing checks signatures or hashes at run time.

A web service has to pass such a URL on from its users, for example from a
setting, and its Content Security Policy must allow that origin in `script-src`
and `connect-src`. The replacement runs as code of the page: use only a URL that
the user entered, never one from a link or from another user.
