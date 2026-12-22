// Runs on the page. Uses the README example exactly as documented.
import { DeepAnalysis, mountDeepAnalysisTab } from '../examples/rzwasi-client.mjs'
import { assert, createReporter } from '../tests/engine-suite.mjs'
import { buildElf } from '../tests/fixture.mjs'

const lines = []
const { test, note, state } = createReporter((line) => lines.push(line))
const { bytes, expected } = buildElf()
const requests = async () => (await fetch('/__requests')).json()
const engineRequests = async () => (await requests()).filter((r) => /rizin\.(js|wasm)$/.test(new URL(r.path, location.href).pathname))
const expectJsdec = new URL(location.href).searchParams.get('jsdec') === '1'
const crossGlueUrl = new URL(location.href).searchParams.get('crossGlueUrl')

await test('page is not cross-origin isolated', () => {
  assert.equal([self.crossOriginIsolated, typeof SharedArrayBuffer], [false, 'undefined'], 'isolation')
})

await test('nothing is loaded before the Deep Analysis tab is opened', async () => {
  let rendered
  const done = new Promise((resolve) => { rendered = resolve })
  const file = new File([bytes], 'sample.elf')
  const analysis = mountDeepAnalysisTab({ tab: document.querySelector('#deep'), getFile: () => file, render: rendered })
  document.querySelector('#overview').click()
  await new Promise((resolve) => setTimeout(resolve, 300))
  assert.equal((await requests()).filter((r) => /rzwasi-worker|\/dist\//.test(r.path)), [], 'early requests')
  document.querySelector('#deep').click()
  const { functions, error } = await done
  if (error) throw error
  assert.equal(functions.map((f) => f.address), [expected.entry, expected.callee], 'functions')
  const loaded = await engineRequests()
  assert.equal(loaded.map((r) => [r.path, r.type]), [['/nested/app/v1/dist/rizin.js', 'text/javascript'], ['/nested/app/v1/dist/rizin.wasm', 'application/wasm']], 'engine requests')
  const cfg = await analysis.cfg(expected.callee)
  assert.equal(cfg.edges.length, 4, 'cfg through the Worker')
  assert((await analysis.xrefsTo(expected.callee)).some((x) => x.from === expected.callSite), 'xrefs through the Worker')
  analysis.dispose()
  note(`requests after the click: ${loaded.map((r) => r.path).join(' ')}`)
})

await test('bytes are transferred and other actions are refused', async () => {
  const analysis = new DeepAnalysis()
  const own = bytes.slice()
  await analysis.open('a.elf', own)
  assert.equal(own.byteLength, 0, 'transferred view')
  const shared = new Uint8Array(bytes.length + 8)
  shared.set(bytes, 8)
  await analysis.open('b.elf', shared.subarray(8))
  assert.equal(shared.byteLength, bytes.length + 8, 'unrelated bytes stay')
  await assert.rejects('INVALID_PATH', analysis.open('../x', bytes.slice()))
  await assert.rejects('INVALID_ADDRESS', analysis.xrefsTo('0; !ls'))
  assert.equal((await analysis.functions()).length, 2, 'still usable')
  analysis.dispose()
  const worker = new Worker('../examples/rzwasi-worker.mjs', { type: 'module' })
  const reply = await new Promise((resolve, reject) => {
    worker.onmessage = (e) => resolve(e.data)
    worker.onerror = reject
    worker.postMessage({ id: 1, action: 'cmd', payload: { command: 'iIj' } })
  })
  worker.terminate()
  assert.equal([reply.ok, reply.code], [false, 'INVALID_ARGUMENT'], 'raw command')
})

await test('a timeout kills the Worker and the next open starts a new one', async () => {
  const slow = new DeepAnalysis({ timeoutMs: 1 })
  const both = [slow.open('a.elf', bytes.slice()), slow.functions()]
  for (const p of both) await assert.rejects('TIMEOUT', p)
  const analysis = new DeepAnalysis({ timeoutMs: 60_000 })
  await analysis.open('a.elf', bytes.slice())
  const pending = analysis.functions()
  analysis.dispose(Object.assign(new Error('timeout'), { code: 'TIMEOUT' }))
  await assert.rejects('TIMEOUT', pending)
  assert.equal((await analysis.open('a.elf', bytes.slice())).length, 2, 'recreated Worker')
  analysis.dispose()
})

await test('a failed postMessage clears its timer and keeps the Worker alive', async () => {
  const RealWorker = globalThis.Worker
  let terminated = 0
  globalThis.Worker = class {
    terminate() { terminated++ }
    postMessage(msg, transfer) {
      structuredClone(msg, { transfer })
      queueMicrotask(() => this.onmessage?.({ data: { id: msg.id, ok: true, value: ['ok'] } }))
    }
  }
  try {
    const analysis = new DeepAnalysis({ timeoutMs: 60 })
    const own = bytes.slice()
    assert.equal(await analysis.open('a.elf', own), ['ok'], 'initial open')
    assert.equal(own.byteLength, 0, 'transferred view')
    let failed
    try { await analysis.open('detached.elf', own) } catch (e) { failed = e }
    assert.equal(failed?.name, 'DataCloneError', 'reused detached buffer')
    await new Promise((resolve) => setTimeout(resolve, 150))
    assert.equal([terminated, await analysis.functions()], [0, ['ok']], 'healthy Worker survived')
    analysis.dispose()
  } finally {
    globalThis.Worker = RealWorker
  }
})

// The complete engine suite, inside a dedicated module Worker.
const inner = await new Promise((resolve) => {
  const worker = new Worker('./suite-worker.mjs', { type: 'module' })
  worker.onmessage = ({ data }) => { worker.terminate(); resolve(data) }
  worker.onerror = (e) => resolve({ state: { passed: 0, failed: 1 }, lines: [`FAIL suite Worker: ${e.message}`] })
  worker.postMessage({ expectJsdec, crossGlueUrl })
})

await fetch('/__result', { method: 'POST', body: JSON.stringify({
  userAgent: navigator.userAgent, passed: state.passed + inner.state.passed, failed: state.failed + inner.state.failed, lines: [...lines, ...inner.lines] }) })
