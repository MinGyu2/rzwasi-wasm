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
