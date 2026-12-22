# rzwasi-wasm

A locally built, tested and packaged [Rizin](https://github.com/rizinorg/rizin)
engine for the browser, from [IndAlok/rzwasi](https://github.com/IndAlok/rzwasi).
`dist/` holds an ES module with TypeScript declarations and no runtime
dependencies. It runs in module Workers and in Node, on one thread, without
SharedArrayBuffer or COOP/COEP headers.

**Do not distribute `dist/` yet.** The stock Rizin build links GPL-2.0-only
files together with GPL-3.0-or-later, LGPL-3.0-only and Apache-2.0 code. See
[Licensing](#licensing).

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

The checkout in `rzwasi/` stays clean. A disposable copy gets two patches.

- `0001-link-es-module-factory.patch` changes the link settings from a classic
  script to an ES module with a factory function.
- `0002-session-console-isolation.patch` fixes upstream bugs that show up with
  two open sessions: the second one could not open a file, and closing the newer
  one left the older one using freed memory.

`locks/abi.json` holds the expected C signatures. A build stops with 14 when
upstream changes them.

## Deploying

An atomic local swap does not make several HTTP requests consistent. Put each
release under an immutable, versioned path such as `/engines/<fingerprint>/`,
serve `rizin.wasm` as `application/wasm`, and switch the import last.

`rizin.wasm` is larger than the 25 MiB limit for one Cloudflare Workers static
asset. Use object storage or another host and pass `wasmUrl`. Without the
`wasm-opt` pass the file is also close to GitHub's 50 MiB warning.

## Licensing

rzwasi declares LGPL-3.0-only, but the engine contains many components.
`dist/THIRD_PARTY_LICENSES.txt` and `components` in the manifest name each one
with its licence and the linked objects that show it is included.

There is one unresolved problem, recorded under `licensing` in the manifest.
Rizin's default configuration links GPL-2.0-only files (the QNX debugger library
and the Lanai disassembler header). GPL-2.0-only cannot be combined with
GPL-3.0-or-later, LGPL-3.0-only or Apache-2.0 code in one distributed binary.
Rizin's Meson option `use_gpl=false` leaves them out, along with the ARC, CRIS,
Lanai and Z80 plugins. That changes the stock feature set, so it is not applied
here. This is an engineering audit, not legal advice.

`sources/` holds the complete corresponding source of each release as one
archive, which the pipeline itself builds from. `dist/SOURCE.md` explains what to
offer to recipients and how they rebuild or replace the engine.

## Tests

```sh
node tests/smoke-rzwasi.mjs [release-directory]
RZWASI_BROWSER=/path/to/firefox node tests/browser-worker.test.mjs [release-directory]
node tests/types.test.mjs [release-directory]
python3 -B tests/pipeline_test.py [TestClass...]
```

Temporary files go to `.tmp/`. The first three also run on every build. They analyse a small ELF generated in
memory and never execute it. Tests named "simulated", and all of
`pipeline_test.py`, use stand-ins for the engine or the compile step.
