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

`rizin.wasm` also contains unmodified code under `LGPL-2.1-only`: `libmspack`
(for PDB/CAB extraction) and `librz/hash/algorithms/sm3` (for SM3 hashing). The
archive holds them uncombined in their own directories:

- `sources/rizin/subprojects/libmspack`
- `sources/rizin/librz/hash/algorithms/sm3`

The release pipeline blocks publishing unless `manifest.json` records
`licensing.release_ready === true` and `licensing.unresolved.length === 0`.
Deployment pipelines should enforce the same check before uploading `dist/`.

## LGPL version note (engineering summary, not legal advice)

- `LGPL-3.0-only`: Rizin core, `libdemangle`, `nettle`, `rizin-shell-parser`,
  `rzar`, `rzgdb`, `rzheap`, `rzwinkd`, and the `IndAlok/rzwasi` shims
  (`rzweb_emscripten_stubs.c`, `rzweb_session_api.c`,
  `rz_emscripten_thread_stubs.h`, covered by `rzwasi/LICENSE`).
- `LGPL-2.1-or-later`: listed in `licenses/components.json` under `lgpl_files`;
  the "or later" clause permits using those files under LGPL-3.0.
- `LGPL-2.1-only`: `libmspack` and `librz/hash/algorithms/sm3` (exact file list
  in `licenses/components.json` under `lgpl_files`). These files do not carry an
  "or later" clause, so they cannot be used under LGPL-3.0 instead. Separately,
  LGPL-2.1 Section 3 lets a recipient apply the ordinary GPL, version 2 or a newer
  published version such as GPL-3.0, to a given copy by altering its license
  notices; this is irreversible for that copy. This project does not use that
  option: both components are unmodified and stay under `LGPL-2.1-only`.
  Legal counsel should review the combination of `LGPL-2.1-only` and
  `LGPL-3.0-only` code in a single linked WASM binary; if strict single-version
  compatibility is required, remove or replace those components and rebuild.
- Rizin headers without inline `SPDX-License-Identifier` tags are attributed via
  Rizin's `REUSE.toml` (and `rzwasi`-added files via `rzwasi/LICENSE`); see
  `attribution` and `attribution_paths` in `licenses/components.json`.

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

### Sample Terms of Service clause (review with legal counsel)

> This service incorporates third-party open-source library components governed
> by the GNU Lesser General Public License (including LGPL-3.0-only and
> LGPL-2.1-only; see the Open Source Notices page for complete texts and
> corresponding source downloads). Nothing in these Terms restricts your right
> to modify those LGPL-covered library components, to replace them using the
> documented engine-loading interface, or to perform reverse engineering solely
> to debug your modifications to those components. This exception does not
> grant rights to proprietary portions of the service that are independent of
> those libraries.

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

## Deployment verification

Before and after deploying `dist/` and `sources/`, run:

    node scripts/verify-deployment.mjs https://example.org/rzwasi/

It checks `manifest.json` (`release_ready === true`, `unresolved === []`,
`use_gpl === false`), ensures all required files are present in
`manifest.artifacts`, verifies HTTP 200 and SHA-256/size of every artifact listed
in `manifest.json` (including every individual license text), checks
`application/wasm` and JavaScript MIME types, and verifies streamed
SHA-256/size of the corresponding source archive (pass `--source-url` if hosted
on a separate server or CDN, and `--check-cors <origin>` to verify CORS headers).
