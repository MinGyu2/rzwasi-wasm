# rzwasi-wasm

A locally built, tested and packaged [Rizin](https://github.com/rizinorg/rizin)
engine for the browser, from [IndAlok/rzwasi](https://github.com/IndAlok/rzwasi).
`dist/` holds an ES module with TypeScript declarations and no runtime
dependencies. It runs in module Workers and in Node, on one thread, without
SharedArrayBuffer or COOP/COEP headers.

**Licensing status.** Rizin is built with `-Duse_gpl=false` (omitting the QNX
remote IO/debug plugins and the GNU binutils-derived ARC, CRIS, Lanai and Z80
plugins) to avoid GPL-2.0-only incompatibilities. Builds fail and cannot be
published if `licensing.release_ready` is not `true` or `licensing.unresolved`
is non-empty. See [Licensing](#licensing) for distribution obligations.

## Use in a page

Nothing is downloaded until the user opens the Deep Analysis tab. The engine
lives in a dedicated Worker, because a WASM call blocks its thread and can only
be stopped by terminating the Worker. Both files are in `examples/`, and the
browser test runs exactly these files.

```html
<button id="deep">Deep Analysis</button>
<script type="module">
  import { mountDeepAnalysisTab } from './examples/rzwasi-client.mjs'

  mountDeepAnalysisTab({
    tab: document.querySelector('#deep'),
    getFile: () => document.querySelector('input[type=file]').files[0],
    render: ({ functions, error }) => console.log(error ?? functions),
  })
</script>
```

`rzwasi-client.mjs`, on the page:

```js
// Page side: owns the Worker, enforces timeouts and replaces a dead engine.
const FATAL = new Set(['ABORTED', 'ENGINE_CRASHED', 'RUNTIME_DEAD', 'LOAD_FAILED', 'INTERNAL'])
const MAX_INPUT = 256 * 1024 * 1024

export class DeepAnalysis {
  #worker = null
  #pending = new Map()
  #nextId = 1
  #timeoutMs

  constructor({ timeoutMs = 120_000 } = {}) {
    this.#timeoutMs = timeoutMs
  }

  /** `bytes` is transferred: the caller's Uint8Array is empty afterwards. */
  open(name, bytes) {
    if (bytes.byteLength > MAX_INPUT) return Promise.reject(new RangeError('File is too large'))
    // Transfer only this view, not unrelated data that shares its buffer.
    const own = bytes.byteLength === bytes.buffer.byteLength ? bytes : bytes.slice()
    return this.#request('open', { name, bytes: own }, [own.buffer])
  }
  functions() { return this.#request('functions') }
  xrefsTo(address) { return this.#request('xrefsTo', { address }) }
  xrefsFrom(address) { return this.#request('xrefsFrom', { address }) }
  cfg(address) { return this.#request('cfg', { address }) }

  /** Frees the engine and all of its memory. The next open() starts a new one. */
  dispose(reason = new Error('Analysis was disposed')) {
    this.#worker?.terminate()
    this.#worker = null
    for (const { reject, timer } of this.#pending.values()) {
      clearTimeout(timer)
      reject(reason)
    }
    this.#pending.clear()
  }

  #start() {
    const worker = new Worker(new URL('./rzwasi-worker.mjs', import.meta.url), { type: 'module' })
    worker.onmessage = ({ data }) => {
      const call = this.#pending.get(data.id)
      if (!call) return
      this.#pending.delete(data.id)
      clearTimeout(call.timer)
      if (data.ok) return call.resolve(data.value)
      const error = Object.assign(new Error(data.message), { code: data.code })
      call.reject(error)
      if (FATAL.has(data.code)) this.dispose(error)
    }
    worker.onerror = (event) => this.dispose(new Error(event.message || 'Worker failed to load'))
    return worker
  }

  #request(action, payload, transfer = []) {
    this.#worker ??= this.#start()
    return new Promise((resolve, reject) => {
      const id = this.#nextId++
      // A synchronous WASM call cannot be interrupted from inside: kill the Worker.
      const timer = setTimeout(() => this.dispose(Object.assign(new Error(`${action} timed out`), { code: 'TIMEOUT' })), this.#timeoutMs)
      this.#pending.set(id, { resolve, reject, timer })
      try {
        this.#worker.postMessage({ id, action, payload }, transfer)
      } catch (error) {
        clearTimeout(timer)
        this.#pending.delete(id)
        reject(error)
      }
    })
  }
}

/** Starts nothing until the user opens the "Deep Analysis" tab. */
export function mountDeepAnalysisTab({ tab, getFile, render, analysis = new DeepAnalysis() }) {
  tab.addEventListener('click', async () => {
    try {
      const file = getFile()
      const functions = await analysis.open(file.name, new Uint8Array(await file.arrayBuffer()))
      render({ functions })
    } catch (error) {
      render({ error })
    }
  }, { once: true })
  addEventListener('pagehide', () => analysis.dispose(), { once: true })
  return analysis
}
```

`rzwasi-worker.mjs`, in the Worker:

```js
// Dedicated module Worker. Only the typed actions below can be reached through
// messages; raw Rizin commands are deliberately not among them.
import { initRzwasi, RzwasiError } from '../dist/index.mjs'

let session
const opened = () => session ?? raise('NO_FILE', 'Send "open" first')
const raise = (code, message) => { throw new RzwasiError(code, message) }

const actions = {
  async open({ name, bytes }) {
    if (!session) session = (await initRzwasi()).createSession()
    session.openBytes(`/work/${name}`, bytes)
    session.analyzeAll()
    return session.listFunctions()
  },
  functions: () => opened().listFunctions(),
  xrefsTo: ({ address }) => opened().getXrefsTo(address),
  xrefsFrom: ({ address }) => opened().getXrefsFrom(address),
  cfg: ({ address }) => opened().getFunctionCfg(address),
  close() {
    session?.close()
    session = undefined
  },
}

let queue = Promise.resolve()
self.onmessage = ({ data }) => {
  queue = queue.then(async () => {
    const { id, action, payload } = data ?? {}
    try {
      if (!Object.hasOwn(actions, action)) raise('INVALID_ARGUMENT', 'Unknown action')
      self.postMessage({ id, ok: true, value: await actions[action](payload ?? {}) })
    } catch (error) {
      self.postMessage({ id, ok: false, code: error?.code ?? 'INTERNAL', message: String(error?.message ?? error) })
    }
  })
}
```

## API

```js
import { initRzwasi } from './dist/index.mjs'

const runtime = await initRzwasi()
const session = runtime.createSession()
session.openBytes('/work/sample.elf', bytes)
session.analyzeAll()
const [first] = session.listFunctions()
session.getXrefsTo(first.address)
session.close()
```

`dist/index.d.ts` is the reference. TypeScript 5.2 or newer is required; the
file itself pulls in the `esnext.disposable` library, so `lib` needs no change.
`Symbol.dispose` is attached only where the JavaScript engine has it.

**Finding the WASM file.** `wasmBinary` wins over `wasmUrl`, which wins over
`locateFile`, which wins over `rizin.wasm` next to `index.mjs`. Relative URLs
resolve against `index.mjs`, not the page. The build has no other sidecar.

**Replacing the engine.** `initRzwasi({ glueUrl })` loads another `rizin.js`, with
`rizin.wasm` from the same directory unless one of the options above names it.
The LGPL gives users the right to run their own build, so a service should offer
this as a setting. `dist/SOURCE.md` describes the steps and the precautions.

**Sessions.** A runtime has 8 slots. Every open copies the bytes to a private
path in the in-memory file system, so two sessions can use the same name.
Files open read-only with Rizin's I/O cache on. Opening another file replaces
the current one. If that fails with `OPEN_FAILED`, the previous file is gone as
well, and the session answers `NO_FILE` until an open succeeds. Errors found
before the engine is involved, such as `INVALID_PATH` or `EMPTY_INPUT`, leave the
current file open. `close()` and `free()` are the same and may be repeated.

**Malformed files.** Rizin opens almost anything as raw bytes, so a successful
open does not prove that the format was recognised. Check `cmdJson('iIj')`.

**Command line.** `callMain(['-v'])` runs Rizin's command line once and returns
its exit status. The runtime is then used up, and one that has created a session
cannot run it. Rizin itself returns 0 for an unknown option.

**Fatal errors.** After `ABORTED` or `ENGINE_CRASHED` the whole runtime is dead
(`RUNTIME_DEAD`). Terminate the Worker and start another.

**Trust.** `cmd`, `cmdJson` and `callMain` pass text to Rizin's command language
and are for trusted callers only. Do not forward messages or user input to them.
Addresses given to the typed methods are validated as unsigned 64-bit values and
rewritten as hex. Inputs are limited to 256 MiB.

### Rizin commands behind the typed methods

| Method | Command | Fields used |
|---|---|---|
| `analyzeAll` | `aaa` | |
| `listFunctions` | `aflj` | `offset name size realsz minbound maxbound nbbs edges cc bits noreturn type calltype signature` |
| `getXrefsTo` | `axtj @ addr` | `from to type` |
| `getXrefsFrom` | `axfj @ addr` | `from to type` |
| `getFunctionCfg` | `afij`, `agf json`, `afbj`, all `@ addr` | graph nodes and `out_nodes`; blocks with `jump`, `fail`, `switch_op` |

`getXrefsFrom` needs the address of the instruction, not of its function.
Integers above 2^53 arrive as bigint. Rizin's calling-convention and type
databases are not part of the upstream WASM build: `callingConvention` is usually
undefined, and Rizin prints warnings about it to `onStderr`.

## Building and updating

```sh
scripts/bootstrap-toolchain.sh   # once: Emscripten, Meson, Ninja, TypeScript into .emsdk/
./update-rzwasi.sh               # build, test and publish dist/, or "noop"
./update-rzwasi.sh --check       # 0 current, 10 drift, anything else is an error
./update-rzwasi.sh --help        # all options and exit codes
```

The host must provide bash, bubblewrap, git, node, python3, a C compiler, gzip,
xz, flock and Firefox or Chromium. A build takes several minutes on 8 cores.

The checkout may live in any directory you own, except below `/tmp`, `/opt` or
another path that the sandbox mounts itself, directly below `/`, or in a path
with spaces, colons, quotes, backslashes or dollar signs. The script stops with 3
there, and also when it was copied without the rest of the project.

**What is followed.** By default the branch that the remote's HEAD names, even
when tags exist, because rzwasi ships patch-only commits. Its `VERSION` file
selects the Rizin release unless `--rizin-version` is given. A build is current
only for the options it was made with, so pass the same ones to `--check`.

**What `--check` can see.** A moved branch or release tag, changed pins, scripts,
patches, tests or wrapper sources, a modified checkout, and missing, damaged or
unlisted files in `dist/` and `sources/`. It writes nothing. It does not run the
installed tools; a normal run compares those with their pins. For a full commit
id it cannot tell whether the remote still offers that commit.

**Isolation.** All work runs in a bubblewrap sandbox: the host is read-only, only
this directory is writable, its siblings and your home are not visible, and
compiling and testing have no network. The script reads the kernel's mount table
to confirm this and stops with 13 otherwise.

**Publishing.** A release is tested in `.dist.staging-*`, checked again and then
swapped with `dist/` in one `renameat2(RENAME_EXCHANGE)`. The old release is
deleted only after the new one passes a final check in place; otherwise the swap
is reversed. If the machine stops in between, `.dist.journal.json` lets the next
normal run finish or undo the swap. If it reports that it cannot decide, nothing
has been deleted: compare `dist/` with the directory named in the journal.

**Integrity.** `manifest.json` lists size, gzip size and SHA-256 of every file.
That detects corruption, not tampering: whoever can change a file can change the
manifest too. Keep a trusted copy of the manifest hash if that matters.

### Changes to upstream

The checkout in `rzwasi/` stays clean. A disposable copy gets three patches.

- `0001-link-es-module-factory.patch` changes the link settings from a classic
  script to an ES module with a factory function.
- `0002-session-console-isolation.patch` fixes upstream bugs that show up with
  two open sessions: the second one could not open a file, and closing the newer
  one left the older one using freed memory.
- `0003-disable-gpl-plugins.patch` passes `-Duse_gpl=false` to Rizin's Meson
  configuration, excluding the QNX remote debugger/IO plugins and the
  binutils-derived ARC, CRIS, Lanai and Z80 plugins so no GPL-2.0-only code is
  linked into `rizin.wasm`.

`locks/abi.json` holds the expected C signatures. A build stops with 14 when
upstream changes them.

## Deploying

An atomic local swap does not make several HTTP requests consistent. Put each
release under an immutable, versioned path such as `/engines/<fingerprint>/`,
serve `rizin.wasm` as `application/wasm`, and switch the import last.

Deploy the matching corresponding-source archive alongside `dist/` so users can
download it from the same place at no extra charge, and replace it on every
rebuild:

```text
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
    └── rzwasi-wasm-source-....tar.xz
```

Before uploading, enforce the release gate:

```js
if (
  manifest.licensing.release_ready !== true ||
  manifest.licensing.unresolved.length !== 0
) {
  throw new Error('Unresolved licensing obligations')
}
```

`rizin.wasm` is larger than the 25 MiB limit for one Cloudflare Workers static
asset. Use object storage or another host and pass `wasmUrl`. Without the
`wasm-opt` pass the file is also close to GitHub's 50 MiB warning.

## Licensing

Original files in this repository (`update-rzwasi.sh`, `scripts/`, `patches/`,
`locks/`, `js/`, `examples/`, `tests/`, `README.md`, `LICENSE`) are licensed
under `LGPL-3.0-only` (see [LICENSE](./LICENSE)), matching upstream
`IndAlok/rzwasi` (`LGPL-3.0-only`). LGPL-3.0 incorporates the terms of GPL-3.0,
whose full text is in [COPYING](./COPYING).

Built artifacts combine Rizin and third-party components.
`dist/THIRD_PARTY_LICENSES.txt`, `dist/licenses/components.json`, and
`licensing` in `dist/manifest.json` record every linked component, its license,
its explicit license election when upstream offers `OR` alternatives (`blake2`:
`CC0-1.0`, `blake3`: `CC0-1.0`, `zstd`: `BSD-3-Clause`, Emscripten JS runtime:
`MIT`), and the linked objects that prove inclusion.

`0003-disable-gpl-plugins.patch` builds Rizin with `-Duse_gpl=false`, removing
the GPL-2.0-only QNX remote debugger/IO plugins and the ARC, CRIS, Lanai and Z80
GNU plugins. `build.py` verifies `WITH_GPL 0` in `rz_userconf.h`, and the
pipeline refuses to publish (and `--check` reports drift) unless
`licensing.release_ready === true` and `licensing.unresolved.length === 0`.
`tests/smoke-rzwasi.mjs` enforces the same gate.

Upstream REUSE license files that keep placeholder text (for example
`capstone-next`'s `LICENSE_BSD_3_CLAUSE.txt` and `libdemangle`'s `MIT.txt`) and
generic files in `licenses/spdx/` are preserved verbatim; actual copyright
holders extracted from linked source files (including wrapped multi-line notices)
are listed in `dist/THIRD_PARTY_LICENSES.txt` and
`dist/licenses/components.json`. Embedded subproject components with separate
notices (`tree-sitter-icu` under `Unicode-DFS-2016` and `capstone-musashi`
under `MIT`) are tracked separately, and the audit flags unregistered nested
`LICENSE`/`COPYING`/`NOTICE` files or unexpected inline license text in any
linked external subproject. Any linked files without an
`SPDX-License-Identifier` tag are listed under `untagged_paths` in
`dist/licenses/components.json` and scanned for copyleft text.

**Commercial or closed web services.** Under LGPL-3.0 Section 4 (and LGPL-2.1
Section 6 for `libmspack` and `librz/hash/algorithms/sm3`), you may combine the
engine with a proprietary web service if you display the required license
notices, offer the matching corresponding source (including modifications) at no
further charge, let users replace the engine (such as via
`initRzwasi({ glueUrl })`), and do not forbid reverse engineering needed to debug
library modifications. This is an engineering audit, not legal advice.

Every linked Rizin file without an inline `SPDX-License-Identifier` tag is
attributed through upstream `REUSE.toml` or `rzwasi/LICENSE` (for files added by
`IndAlok/rzwasi`), and any truly unattributed file fails the release gate; see
`attribution` and `attribution_paths` in `dist/licenses/components.json`.
Linked `LGPL-2.1-only` files (`libmspack` and `librz/hash/algorithms/sm3`) and
`LGPL-2.1-or-later` files are itemized separately under `lgpl_files` in
`dist/licenses/components.json` and `dist/THIRD_PARTY_LICENSES.txt`; because
`LGPL-2.1-only` has no "or later" clause, legal counsel should review the
combined binary.

`dist/MODIFICATIONS.md` states what was changed in rzwasi and Rizin, and when. It
is generated from the `Date:` line of each patch, the date of the rzwasi commit
and the diff of the Rizin tree. The build stops if a patch has no date or if a
file under LGPL-2.1 is modified, because that license wants a notice in the file.

`sources/` holds the complete corresponding source of each release as one
archive, which the pipeline itself builds from. `dist/SOURCE.md` explains what to
offer to recipients, provides a sample Terms of Service clause to review with
legal counsel, and describes how recipients rebuild or replace the engine.
Verify a live deployment (all artifacts listed in `manifest.json`, MIME types,
and the corresponding source archive) with:

```sh
node scripts/verify-deployment.mjs https://example.org/rzwasi/
```

## Tests

```sh
node tests/smoke-rzwasi.mjs [release-directory]
RZWASI_BROWSER=/path/to/firefox node tests/browser-worker.test.mjs [release-directory]
node tests/types.test.mjs [release-directory]
node tests/verify-deployment.test.mjs [release-directory]
python3 -B tests/pipeline_test.py [TestClass...]
```

Temporary files go to `.tmp/`. The first three also run on every build. They analyse a small ELF generated in
memory and never execute it. Tests named "simulated", and all of
`pipeline_test.py`, use stand-ins for the engine or the compile step.
