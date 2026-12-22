// Runs on the page. Uses the README example exactly as documented.
import { DeepAnalysis, mountDeepAnalysisTab } from '../examples/rzwasi-client.mjs'
import { assert, createReporter } from '../tests/engine-suite.mjs'
import { buildElf } from '../tests/fixture.mjs'

const lines = []
const { test, note, state } = createReporter((line) => lines.push(line))
const { bytes, expected } = buildElf()
const requests = async () => (await fetch('/__requests')).json()
const engineRequests = async () => (await requests()).filter((r) => /rizin\.(js|wasm)$/.test(r.path))
const expectJsdec = new URL(location.href).searchParams.get('jsdec') === '1'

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

// The complete engine suite, inside a dedicated module Worker.
const inner = await new Promise((resolve) => {
  const worker = new Worker('./suite-worker.mjs', { type: 'module' })
  worker.onmessage = ({ data }) => { worker.terminate(); resolve(data) }
  worker.onerror = (e) => resolve({ state: { passed: 0, failed: 1 }, lines: [`FAIL suite Worker: ${e.message}`] })
  worker.postMessage({ expectJsdec })
})

await fetch('/__result', { method: 'POST', body: JSON.stringify({
  userAgent: navigator.userAgent, passed: state.passed + inner.state.passed, failed: state.failed + inner.state.failed, lines: [...lines, ...inner.lines] }) })
