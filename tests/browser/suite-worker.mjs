import * as api from '../dist/index.mjs'
import { assert, createReporter, runEngineSuite } from '../tests/engine-suite.mjs'

self.onmessage = async ({ data }) => {
  const lines = []
  const { test, note, state } = createReporter((line) => lines.push(line))
  try {
    await test('environment is a non-isolated dedicated module Worker', () => {
      assert.equal([self.constructor.name, self.crossOriginIsolated], ['DedicatedWorkerGlobalScope', false], 'scope')
    })
    const info = await runEngineSuite({ api, load: {}, test, note, expectJsdec: data.expectJsdec })
    const requests = async () => (await (await fetch('/__requests')).json()).map((r) => r.path)
    const version = async (options) => (await api.initRzwasi(options)).info().rizinVersion
    await test('wasmUrl, locateFile and wasmBinary overrides', async () => {
      const dist = '/nested/app/v1/dist/'
      assert.equal(await version({ wasmUrl: './rizin.wasm?explicit' }), info.rizinVersion, 'relative wasmUrl')
      assert.equal(await version({ wasmUrl: new URL('/alias/engine.wasm', location.href) }), info.rizinVersion, 'absolute wasmUrl')
      const asked = []
      assert.equal(await version({ locateFile: (path, prefix) => (asked.push([path, prefix]), `/alias/${path}`) }), info.rizinVersion, 'locateFile')
      assert.equal(asked, [['rizin.wasm', new URL(dist, location.href).href]], 'locateFile calls')
      const seen = await requests()
      for (const p of [`${dist}rizin.wasm?explicit`, '/alias/engine.wasm', '/alias/rizin.wasm']) assert(seen.includes(p), `${p} was not requested`)
      const bytes = await (await fetch(`${dist}rizin.wasm`)).arrayBuffer()
      const before = (await requests()).length
      assert.equal(await version({ wasmBinary: bytes, wasmUrl: './missing.wasm' }), info.rizinVersion, 'wasmBinary')
      assert(!(await requests()).slice(before).some((p) => p.includes('.wasm')), 'wasmBinary must not fetch')
      assert.equal(await version({ wasmUrl: '/wrong-mime/rizin.wasm' }), info.rizinVersion, 'fallback without application/wasm')
    })
    await test('load failures reject and a later load succeeds', async () => {
      const missing = await assert.rejects('LOAD_FAILED', api.initRzwasi({ wasmUrl: './missing.wasm' }), '404')
      assert(missing.message.includes('404'), missing.message)
      await assert.rejects('LOAD_FAILED', api.initRzwasi({ wasmUrl: '/broken/rizin.wasm' }), 'invalid module')
      await assert.rejects('LOAD_FAILED', api.initRzwasi({ wasmUrl: '/dropped/rizin.wasm' }), 'dropped connection')
      assert.equal(await version(), info.rizinVersion, 'recovery')
    })
  } catch (error) {
    state.failed++
    lines.push(`FAIL suite stopped: ${error?.stack ?? error}`)
  }
  self.postMessage({ state, lines })
}
