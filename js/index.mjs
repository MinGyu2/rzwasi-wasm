// SPDX-License-Identifier: LGPL-3.0-only
// Browser/Node wrapper around the rzwasi session ABI. Zero runtime dependencies.
//
// Importing this module does not load the engine: rizin.js and rizin.wasm are
// requested by the first initRzwasi() call only.
import { BUILD_INFO } from './build-info.mjs'

const WORK_ROOT = '/work'
const PRIVATE_ROOT = '/work/.rzwasi'
const U64_MAX = 0xffff_ffff_ffff_ffffn
const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER)

/** Hard limits enforced before any byte reaches the engine. */
export const LIMITS = Object.freeze({
  sessions: BUILD_INFO.maxSessions,
  inputBytes: 256 * 1024 * 1024,
  commandChars: 64 * 1024,
  virtualPathChars: 1024,
  pathComponentBytes: 255,
})

/** Every error raised by this module. `code` is stable, `message` is not. */
export class RzwasiError extends Error {
  constructor(code, message, options) {
    super(message, options)
    this.name = 'RzwasiError'
    this.code = code
  }
}

const fail = (code, message, cause) => {
  throw new RzwasiError(code, message, cause === undefined ? undefined : { cause })
}

const excerpt = (text, max = 120) => {
  const s = String(text)
  return JSON.stringify(s.length > max ? `${s.slice(0, max)}…(${s.length} chars)` : s)
}

const isNode = typeof process === 'object' && process !== null &&
  typeof process.versions?.node === 'string' && process.type !== 'renderer'

// ---------------------------------------------------------------------------
// Validation

const isUint8Array = (v) =>
  ArrayBuffer.isView(v) && Object.prototype.toString.call(v) === '[object Uint8Array]'

const isArrayBuffer = (v) => Object.prototype.toString.call(v) === '[object ArrayBuffer]'

/** Canonical lower-case hex for an unsigned 64-bit address; never raw text. */
function toHexAddress(addr) {
  let value
  if (typeof addr === 'bigint') {
    value = addr
  } else if (typeof addr === 'number') {
    if (!Number.isSafeInteger(addr) || addr < 0) {
      fail('INVALID_ADDRESS', 'Address number must be a nonnegative safe integer; use bigint or hex for larger values')
    }
    value = BigInt(addr)
  } else if (typeof addr === 'string') {
    if (!/^(?:0x[0-9a-fA-F]{1,16}|0|[1-9][0-9]{0,19})$/.test(addr)) {
      fail('INVALID_ADDRESS', `Address string must be decimal or 0x-prefixed hex, got ${excerpt(addr, 40)}`)
    }
    value = BigInt(addr)
  } else {
    fail('INVALID_ADDRESS', `Address must be number, bigint or string, got ${typeof addr}`)
  }
  if (value < 0n || value > U64_MAX) fail('INVALID_ADDRESS', 'Address is outside the unsigned 64-bit range')
  return `0x${value.toString(16)}`
}

// Control, format (bidi, zero width), surrogate and separator code points.
const UNSAFE_CHARS = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\\]/u

/** Returns an engine-safe basename; the caller's own name never reaches native code verbatim. */
function checkVirtualPath(path) {
  if (typeof path !== 'string') fail('INVALID_PATH', 'Virtual path must be a string')
  if (path.length > LIMITS.virtualPathChars) fail('INVALID_PATH', 'Virtual path is too long')
  if (!path.startsWith(`${WORK_ROOT}/`)) fail('INVALID_PATH', `Virtual path must be below ${WORK_ROOT}/, got ${excerpt(path, 60)}`)
  if (UNSAFE_CHARS.test(path)) fail('INVALID_PATH', 'Virtual path contains a control character, backslash or other unsafe character')
  if (path.normalize('NFC') !== path) fail('INVALID_PATH', 'Virtual path must be in Unicode NFC form')
  const parts = path.slice(WORK_ROOT.length + 1).split('/')
  const encoder = new TextEncoder()
  for (const part of parts) {
    if (part === '' || part === '.' || part === '..') fail('INVALID_PATH', 'Virtual path contains an empty, "." or ".." component')
    if (part === '.rzwasi') fail('INVALID_PATH', 'Virtual path uses a reserved name')
    if (part !== part.trim()) fail('INVALID_PATH', 'Virtual path component has leading or trailing whitespace')
    if (encoder.encode(part).length > LIMITS.pathComponentBytes) fail('INVALID_PATH', 'Virtual path component is too long')
  }
  return parts.at(-1).replace(/[^A-Za-z0-9._-]/g, '_').replace(/^[.-]/, '_').slice(-64)
}

// ---------------------------------------------------------------------------
// JSON

const JSON_TOKEN = /"[^"\\]*(?:\\[^][^"\\]*)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g
const BIGINT_TAG_PREFIX = '\u0001bigint:'
const BIGINT_TAG_ID = /\u0001bigint:(\d+):/g

/**
 * JSON.parse that keeps integers outside the double-exact range as bigint.
 * Rizin prints 64-bit addresses as bare decimals, which JSON.parse would round.
 */
function parseExactJson(text, command) {
  if (text.trim() === '') fail('INVALID_JSON', `Command ${excerpt(command, 80)} produced no JSON output`)
  try {
    let hasBigInt = false
    for (const [token] of text.matchAll(JSON_TOKEN)) {
      if (token.charCodeAt(0) === 0x22 || token.length < 16 || !/^-?\d+$/.test(token)) continue
      const big = BigInt(token)
      if (big > MAX_SAFE || big < -MAX_SAFE) {
        hasBigInt = true
        break
      }
    }
    if (!hasBigInt) return JSON.parse(text)
    // Validate the original JSON before rewriting integer tokens so invalid
    // inputs like [09007199254740993] or {9007199254740993:1} are rejected.
    JSON.parse(text)
    // Inspect decoded string tokens so escaped forms like "\u0001bigint:0:" cannot collide.
    const usedIds = new Set()
    for (const [token] of text.matchAll(JSON_TOKEN)) {
      if (token.charCodeAt(0) !== 0x22) continue
      if (!token.includes('\\') && !token.includes(BIGINT_TAG_PREFIX)) continue
      const decoded = JSON.parse(token)
      if (!decoded.includes(BIGINT_TAG_PREFIX)) continue
      for (const match of decoded.matchAll(BIGINT_TAG_ID)) usedIds.add(match[1])
    }
    let id = 0
    while (usedIds.has(String(id))) id++
    const tag = `${BIGINT_TAG_PREFIX}${id}:`
    const source = text.replace(JSON_TOKEN, (token) => {
      if (token.charCodeAt(0) === 0x22 || token.length < 16 || !/^-?\d+$/.test(token)) return token
      const big = BigInt(token)
      if (big <= MAX_SAFE && big >= -MAX_SAFE) return token
      return JSON.stringify(tag + token)
    })
    return JSON.parse(source, (_key, value) =>
      typeof value === 'string' && value.startsWith(tag) ? BigInt(value.slice(tag.length)) : value)
  } catch (cause) {
    fail('INVALID_JSON', `Command ${excerpt(command, 80)} did not produce valid JSON: ${excerpt(text)}`, cause)
  }
}

const shape = (where, detail) => fail('UNEXPECTED_SHAPE', `${where}: ${detail}`)

const need = {
  array: (v, where) => (Array.isArray(v) ? v : shape(where, 'expected an array')),
  object: (v, where) => (v !== null && typeof v === 'object' && !Array.isArray(v) ? v : shape(where, 'expected an object')),
  string: (v, where) => (typeof v === 'string' ? v : shape(where, 'expected a string')),
  bool: (v, where) => (typeof v === 'boolean' ? v : shape(where, 'expected a boolean')),
  int: (v, where) => (Number.isSafeInteger(v) ? v : shape(where, 'expected an exactly representable integer')),
  count: (v, where) => (Number.isSafeInteger(v) && v >= 0 ? v : shape(where, 'expected a nonnegative integer')),
  u64: (v, where) => {
    const big = typeof v === 'bigint' ? v : Number.isSafeInteger(v) ? BigInt(v) : shape(where, 'expected an unsigned 64-bit integer')
    return big >= 0n && big <= U64_MAX ? big : shape(where, 'value is outside the unsigned 64-bit range')
  },
}
const optional = (check, v, where) => (v === undefined ? undefined : check(v, where))

function toFunctionInfo(raw, index) {
  const w = `aflj[${index}]`
  const f = need.object(raw, w)
  return {
    address: need.u64(f.offset, `${w}.offset`),
    name: need.string(f.name, `${w}.name`),
    size: need.count(f.size, `${w}.size`),
    realSize: need.count(f.realsz, `${w}.realsz`),
    minAddress: need.u64(f.minbound, `${w}.minbound`),
    maxAddress: need.u64(f.maxbound, `${w}.maxbound`),
    basicBlocks: need.count(f.nbbs, `${w}.nbbs`),
    edges: need.count(f.edges, `${w}.edges`),
    cyclomaticComplexity: need.int(f.cc, `${w}.cc`),
    bits: need.count(f.bits, `${w}.bits`),
    noReturn: need.bool(f.noreturn, `${w}.noreturn`),
    type: need.string(f.type, `${w}.type`),
    callingConvention: optional(need.string, f.calltype, `${w}.calltype`),
    signature: optional(need.string, f.signature, `${w}.signature`),
  }
}

function toXrefs(raw, where) {
  return need.array(raw, where).map((x, i) => {
    const w = `${where}[${i}]`
    need.object(x, w)
    return { from: need.u64(x.from, `${w}.from`), to: need.u64(x.to, `${w}.to`), type: need.string(x.type, `${w}.type`) }
  })
}

/** Joins the `agf json` graph (nodes, edges) with `afbj` (jump/fail/switch roles). */
function toFunctionCfg(entry, name, graph, blocksRaw) {
  const nodes = need.array(need.object(graph, 'agf json').nodes, 'agf json.nodes')
  const details = new Map()
  need.array(blocksRaw, 'afbj').forEach((b, i) => {
    const w = `afbj[${i}]`
    need.object(b, w)
    const switchTargets = b.switch_op === undefined ? [] :
      need.array(need.object(b.switch_op, `${w}.switch_op`).cases ?? [], `${w}.switch_op.cases`)
        .map((c, k) => ({ value: need.u64(c.value, `${w}.cases[${k}].value`), target: need.u64(c.jump, `${w}.cases[${k}].jump`) }))
    details.set(need.u64(b.addr, `${w}.addr`), {
      size: need.count(b.size, `${w}.size`),
      instructions: need.count(b.ninstr, `${w}.ninstr`),
      jump: optional(need.u64, b.jump, `${w}.jump`),
      fail: optional(need.u64, b.fail, `${w}.fail`),
      switchCases: switchTargets,
    })
  })
  const byId = new Map()
  nodes.forEach((n, i) => {
    const w = `agf json.nodes[${i}]`
    need.object(n, w)
    const id = need.count(n.id, `${w}.id`)
    if (byId.has(id)) shape(w, 'duplicate node id')
    const address = need.u64(n.offset, `${w}.offset`)
    if (!details.has(address)) shape(w, `block 0x${address.toString(16)} is missing from afbj`)
    byId.set(id, { address, body: n.body === undefined ? '' : need.string(n.body, `${w}.body`), out: need.array(n.out_nodes, `${w}.out_nodes`) })
  })
  if (byId.size !== details.size) shape('agf json', `has ${byId.size} blocks but afbj has ${details.size}`)

  const blocks = []
  const edges = []
  for (const node of byId.values()) {
    const d = details.get(node.address)
    const successors = []
    for (const id of node.out) {
      const target = byId.get(id)
      if (!target) shape('agf json', `edge from 0x${node.address.toString(16)} points to unknown node`)
      const to = target.address
      successors.push(to)
      let kind = 'other'
      if (d.fail !== undefined && to === d.fail) kind = 'false'
      if (to === d.jump) kind = d.fail === undefined ? 'jump' : 'true'
      if (kind === 'other' && d.switchCases.some((c) => c.target === to)) kind = 'switch'
      edges.push({ from: node.address, to, kind })
    }
    blocks.push({ address: node.address, ...d, successors, disassembly: node.body })
  }
  const order = (a, b) => (a < b ? -1 : a > b ? 1 : 0)
  blocks.sort((a, b) => order(a.address, b.address))
  edges.sort((a, b) => order(a.from, b.from) || order(a.to, b.to))
  return { address: entry, name, blocks, edges }
}

// ---------------------------------------------------------------------------
// Loading

const MODULE_URL = import.meta.url
const MODULE_DIR = new URL('./', MODULE_URL).href

/** Relative URLs always resolve against this module, in every environment. */
function resolveUrl(value, what) {
  try {
    return new URL(value, MODULE_URL)
  } catch (cause) {
    fail('INVALID_OPTION', `${what} is not a valid URL: ${excerpt(value)}`, cause)
  }
}

function wasmLocation(options) {
  if (options.wasmUrl !== undefined) return resolveUrl(options.wasmUrl, 'wasmUrl')
  if (options.locateFile) {
    const located = options.locateFile('rizin.wasm', MODULE_DIR)
    if (typeof located !== 'string' || located === '') fail('INVALID_OPTION', 'locateFile must return a nonempty string')
    return resolveUrl(located, 'locateFile result')
  }
  if (options.glueUrl !== undefined) return new URL('./rizin.wasm', resolveUrl(options.glueUrl, 'glueUrl'))
  return new URL('./rizin.wasm', import.meta.url)
}

async function instantiate(options, imports) {
  if (options.wasmBinary !== undefined) {
    const src = options.wasmBinary
    if (!isUint8Array(src) && !isArrayBuffer(src)) fail('INVALID_OPTION', 'wasmBinary must be a Uint8Array or ArrayBuffer')
    return (await WebAssembly.instantiate(src, imports)).instance // honours byteOffset/byteLength
  }
  const url = wasmLocation(options)
  if (url.protocol === 'file:' && isNode) {
    const { readFile } = await import(/* webpackIgnore: true */ /* @vite-ignore */ 'node:fs/promises')
    return (await WebAssembly.instantiate(await readFile(url), imports)).instance
  }
  const response = await fetch(url, { credentials: 'same-origin' })
  if (!response.ok) fail('LOAD_FAILED', `Fetching ${url.href} failed with HTTP ${response.status}`)
  const mime = (response.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase()
  if (mime === 'application/wasm' && WebAssembly.instantiateStreaming) {
    return (await WebAssembly.instantiateStreaming(response, imports)).instance
  }
  return (await WebAssembly.instantiate(await response.arrayBuffer(), imports)).instance
}

function checkOptions(options) {
  if (options === null || typeof options !== 'object') fail('INVALID_OPTION', 'options must be an object')
  const { glueUrl, wasmUrl, wasmBinary, locateFile, onStdout, onStderr } = options
  for (const [name, fn] of Object.entries({ locateFile, onStdout, onStderr })) {
    if (fn !== undefined && typeof fn !== 'function') fail('INVALID_OPTION', `${name} must be a function`)
  }
  return { glueUrl, wasmUrl, wasmBinary, locateFile, onStdout, onStderr }
}

/**
 * Loads one independent engine instance. Every call creates a new instance with
 * its own memory, filesystem and session slots.
 */
export async function initRzwasi(options = {}) {
  const opts = checkOptions(options)
  const host = { fatal: null, callbackError: null }

  // A throwing callback must not unwind native frames: it is rethrown once the
  // native call has returned.
  const sink = (callback) => (line) => {
    if (!callback) return
    try {
      callback(String(line))
    } catch (error) {
      host.callbackError ??= { error }
    }
  }

  let rejectLoad
  const loadFailure = new Promise((_, reject) => { rejectLoad = reject })
  loadFailure.catch(() => {})

  const moduleArg = {
    noInitialRun: true,
    print: sink(opts.onStdout),
    printErr: sink(opts.onStderr),
    // Without this override the glue would set process.exitCode in Node.
    quit: (_status, toThrow) => { throw toThrow },
    onAbort: (reason) => {
      host.fatal ??= new RzwasiError('ABORTED', `Engine aborted: ${excerpt(reason ?? 'unknown reason')}`)
      rejectLoad(host.fatal)
    },
    instantiateWasm: (imports, onInstance) => {
      instantiate(opts, imports).then((instance) => onInstance(instance)).catch((cause) => rejectLoad(
        cause instanceof RzwasiError ? cause
          : new RzwasiError('LOAD_FAILED', `Loading rizin.wasm failed: ${excerpt(cause?.message ?? cause)}`, { cause })))
      return {}
    },
  }
  if (opts.locateFile) {
    // The glue also asks for the WASM name, which instantiateWasm already covers.
    moduleArg.locateFile = (path) => (path.endsWith('.wasm') ? path : opts.locateFile(path, MODULE_DIR))
  }

  let module
  try {
    const { default: createRizin } = opts.glueUrl === undefined ? await import('./rizin.js')
      : await import(/* webpackIgnore: true */ /* @vite-ignore */ resolveUrl(opts.glueUrl, 'glueUrl').href)
    module = await Promise.race([createRizin(moduleArg), loadFailure])
  } catch (cause) {
    if (cause instanceof RzwasiError) throw cause
    fail('LOAD_FAILED', `Loading the engine failed: ${excerpt(cause?.message ?? cause)}`, cause)
  }
  return new Runtime(module, host)
}

// ---------------------------------------------------------------------------
// Runtime

const INTERNAL = Symbol('rzwasi.internal')

class Runtime {
  #module
  #host
  #api
  #mode = 'unused' // 'unused' -> 'sessions' | 'cli'
  #busy = false
  #serial = 0
  #info

  constructor(module, host) {
    this.#module = module
    this.#host = host
    const missing = [
      ...BUILD_INFO.exportedFunctions.filter((n) => typeof module[`_${n}`] !== 'function'),
      ...['FS', 'cwrap', 'ccall', 'callMain'].filter((n) => module[n] === undefined),
    ]
    if (missing.length) fail('ABI_MISMATCH', `Engine is missing required exports: ${missing.join(', ')}`)
    const { cwrap } = module
    // cwrap's 'string' return copies the borrowed C string before returning.
    this.#api = {
      create: cwrap('rzweb_create_session', 'number', []),
      close: cwrap('rzweb_close_session', 'number', ['number']),
      open: cwrap('rzweb_open_file', 'number', ['number', 'string', 'number', 'number']),
      cmd: cwrap('rzweb_cmd', 'string', ['number', 'string']),
      lastError: cwrap('rzweb_get_last_error', 'string', ['number']),
    }
    module.FS.mkdirTree(PRIVATE_ROOT)
    this.#info = deepFreeze({
      ...structuredClone(BUILD_INFO),
      runtimeExports: Object.keys(module).filter((k) => /^_(?:rzweb_|main$|malloc$|free$)/.test(k)).map((k) => k.slice(1)).sort(),
    })
  }

  info() {
    return this.#info
  }

  createSession() {
    this.#enter('sessions')
    const id = this.#native(() => this.#api.create())
    if (id === 0) fail('SESSION_LIMIT', `No free session: at most ${LIMITS.sessions} can be open per runtime`)
    if (!Number.isInteger(id) || id < 1 || id > LIMITS.sessions) fail('ABI_MISMATCH', `Unexpected session id ${id}`)
    const session = new Session(INTERNAL, {
      id,
      api: this.#api,
      fs: this.#module.FS,
      dir: `${PRIVATE_ROOT}/s${++this.#serial}`,
      native: (fn) => this.#native(fn),
      flush: () => this.#flush(),
      isDead: () => this.#host.fatal !== null,
      assertIdle: () => this.#assertIdle(),
    })
    try {
      this.#flush()
    } catch (error) {
      this.#host.callbackError = null
      session.close()
      throw error
    }
    return session
  }

  callMain(args) {
    if (!Array.isArray(args) || !args.every((a) => typeof a === 'string' && !a.includes('\0'))) {
      fail('INVALID_ARGUMENT', 'callMain expects an array of strings without NUL')
    }
    if (this.#mode === 'cli') fail('CLI_CONSUMED', 'callMain is one-shot: create a new runtime for another run')
    this.#enter('cli')
    // callMain mutates its argument, hence the copy.
    const status = this.#native(() => this.#module.callMain([...args]))
    this.#flush()
    return Number.isInteger(status) ? status : fail('ABI_MISMATCH', 'callMain returned no exit status')
  }

  #enter(mode) {
    if (this.#host.fatal) throw this.#deadError()
    if (this.#mode !== 'unused' && this.#mode !== mode) {
      fail('MIXED_USE', 'A runtime is either for sessions or for one callMain run, not both')
    }
    this.#mode = mode
  }

  #deadError() {
    return new RzwasiError('RUNTIME_DEAD', `Engine is unusable after a fatal error: ${this.#host.fatal.message}`, { cause: this.#host.fatal })
  }

  /** The only path into native code. */
  #native(fn) {
    if (this.#host.fatal) throw this.#deadError()
    this.#assertIdle()
    this.#busy = true
    let result
    try {
      result = fn()
    } catch (cause) {
      // Traps, aborts, exit() and stack overflow all leave native state undefined.
      this.#host.fatal ??= new RzwasiError('ENGINE_CRASHED', `Engine crashed: ${excerpt(cause?.message ?? cause)}`, { cause })
      throw this.#host.fatal
    } finally {
      this.#busy = false
    }
    if (this.#host.fatal) throw this.#host.fatal
    return result
  }

  #assertIdle() {
    if (this.#busy) fail('REENTRANT', 'The engine cannot be used from an onStdout/onStderr callback')
  }

  /** Rethrows an onStdout/onStderr error once bookkeeping is complete. */
  #flush() {
    const pending = this.#host.callbackError
    this.#host.callbackError = null
    if (pending) throw pending.error
  }
}

class Session {
  #core
  #state = 'empty' // 'empty' -> 'open' | 'failed' -> ... -> 'closed'
  #opens = 0
  #file = null

  constructor(token, core) {
    if (token !== INTERNAL) fail('INVALID_ARGUMENT', 'Use runtime.createSession()')
    this.#core = core
    core.fs.mkdir(core.dir)
  }

  openBytes(virtualPath, bytes, options = {}) {
    this.#guard()
    const base = checkVirtualPath(virtualPath)
    if (!isUint8Array(bytes)) fail('INVALID_ARGUMENT', 'bytes must be a Uint8Array')
    if (bytes.byteLength === 0) fail('EMPTY_INPUT', 'bytes is empty (or its buffer was transferred away)')
    if (bytes.byteLength > LIMITS.inputBytes) fail('INPUT_TOO_LARGE', `Input exceeds ${LIMITS.inputBytes} bytes`)
    if (options === null || typeof options !== 'object') fail('INVALID_ARGUMENT', 'options must be an object')
    const { writeMode = false, ioCache = true } = options
    if (typeof writeMode !== 'boolean' || typeof ioCache !== 'boolean') fail('INVALID_ARGUMENT', 'writeMode and ioCache must be booleans')

    const { id, api, fs, dir, native, flush } = this.#core
    const previous = this.#file
    const next = { dir: `${dir}/o${++this.#opens}`, path: `${dir}/o${this.#opens}/${base}` }
    try {
      fs.mkdir(next.dir)
      fs.writeFile(next.path, bytes) // copies; the caller keeps ownership
    } catch (cause) {
      this.#remove(next)
      fail('FILESYSTEM', 'Could not store the input in the in-memory filesystem', cause)
    }
    // From here the native core is reset, so the previous file is gone even if
    // this open fails.
    this.#state = 'failed'
    this.#file = next
    let ok = 0
    let detail = ''
    try {
      ok = native(() => api.open(id, next.path, writeMode ? 1 : 0, ioCache ? 1 : 0))
      if (ok !== 1) {
        detail = native(() => api.lastError(id))
        // Opening a missing path resets the core once more and thereby drops
        // whatever reference to the rejected file is left.
        native(() => api.open(id, `${dir}/none`, 0, 0))
      }
    } finally {
      if (previous) this.#remove(previous)
      if (ok !== 1 && !this.#core.isDead()) {
        this.#remove(next)
        this.#file = null
      }
    }
    if (ok !== 1) fail('OPEN_FAILED', `Rizin could not open the input: ${excerpt(detail || 'no detail')}`)
    this.#state = 'open'
    flush()
  }

  /** Trusted input only: Rizin's command language can read and write MEMFS. */
  cmd(command) {
    this.#guard()
    if (this.#state === 'failed') fail('NO_FILE', 'The last openBytes failed; open a file before running commands')
    if (typeof command !== 'string') fail('INVALID_ARGUMENT', 'command must be a string')
    if (command.includes('\0')) fail('INVALID_ARGUMENT', 'command contains NUL')
    if (command.length > LIMITS.commandChars) fail('INVALID_ARGUMENT', `command exceeds ${LIMITS.commandChars} characters`)
    const { id, api, native, flush } = this.#core
    const output = native(() => api.cmd(id, command))
    flush()
    return output
  }

  cmdJson(command) {
    return parseExactJson(this.cmd(command), command)
  }

  analyzeAll() {
    this.#requireFile()
    this.cmd('aaa')
  }

  listFunctions() {
    this.#requireFile()
    return need.array(this.cmdJson('aflj'), 'aflj').map(toFunctionInfo)
  }

  getXrefsTo(addr) {
    const at = toHexAddress(addr)
    this.#requireFile()
    // At the maximum address Rizin lists every xref, hence the filter.
    return toXrefs(this.cmdJson(`axtj @ ${at}`), 'axtj').filter((x) => x.to === BigInt(at))
  }

  getXrefsFrom(addr) {
    const at = toHexAddress(addr)
    this.#requireFile()
    return toXrefs(this.cmdJson(`axfj @ ${at}`), 'axfj').filter((x) => x.from === BigInt(at))
  }

  getFunctionCfg(addr) {
    const at = toHexAddress(addr)
    this.#requireFile()
    const info = this.cmd(`afij @ ${at}`)
    const found = info.trim() === '' ? [] : need.array(parseExactJson(info, 'afij'), 'afij')
    if (found.length === 0) fail('NO_FUNCTION', `No analyzed function contains ${at}`)
    const fn = need.object(found[0], 'afij[0]')
    const entry = need.u64(fn.offset, 'afij[0].offset')
    const seek = `0x${entry.toString(16)}`
    return toFunctionCfg(entry, need.string(fn.name, 'afij[0].name'),
      this.cmdJson(`agf json @ ${seek}`), this.cmdJson(`afbj @ ${seek}`))
  }

  close() {
    if (this.#state === 'closed') return
    const { id, api, fs, dir, native, flush, isDead } = this.#core
    if (isDead()) { // the whole instance, including MEMFS, is garbage
      this.#state = 'closed'
      return
    }
    this.#core.assertIdle()
    this.#state = 'closed'
    const status = native(() => api.close(id))
    if (this.#file) this.#remove(this.#file)
    this.#file = null
    if (fs.analyzePath(dir).exists) fs.rmdir(dir)
    if (status !== 1) fail('ABI_MISMATCH', `Engine refused to close session (status ${status})`)
    flush()
  }

  free() {
    this.close()
  }

  #guard() {
    if (this.#state === 'closed') fail('SESSION_CLOSED', 'This session has been closed')
    this.#core.assertIdle()
  }

  #requireFile() {
    this.#guard()
    if (this.#state !== 'open') fail('NO_FILE', 'No file is open in this session')
  }

  /** Removes only the file and directory recorded for one open of this session. */
  #remove({ path, dir }) {
    const { fs } = this.#core
    if (fs.analyzePath(path).exists) fs.unlink(path)
    if (fs.analyzePath(dir).exists) fs.rmdir(dir)
  }
}

if (typeof Symbol.dispose === 'symbol') {
  Object.defineProperty(Session.prototype, Symbol.dispose, {
    value() { this.close() }, configurable: true, writable: true,
  })
}

function deepFreeze(value) {
  if (value !== null && typeof value === 'object') {
    Object.values(value).forEach(deepFreeze)
    Object.freeze(value)
  }
  return value
}
