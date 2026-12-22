// SIMULATION: failure paths of js/index.mjs that a healthy engine cannot be
// made to take. The real wrapper runs against a scripted stand-in for rizin.js.
import { copyFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { assert } from './engine-suite.mjs'

const STUB = `
export const script = { open: 1, close: 1, calls: [], fs: new Set(['/work']) }
class ExitStatus { constructor(s) { this.name = 'ExitStatus'; this.status = s } }
export default async function (arg) {
  const { fs } = script
  const FS = {
    mkdirTree: (p) => fs.add(p), mkdir: (p) => { if (fs.has(p)) throw new Error('EEXIST ' + p); fs.add(p) },
    writeFile: (p) => { if (script.diskFull) throw new Error('ENOSPC'); fs.add(p) },
    unlink: (p) => { script.calls.push('unlink ' + p); if (!fs.delete(p)) throw new Error('ENOENT ' + p) },
    rmdir: (p) => { if ([...fs].some((f) => f.startsWith(p + '/'))) throw new Error('ENOTEMPTY ' + p); if (!fs.delete(p)) throw new Error('ENOENT ' + p) },
    analyzePath: (p) => ({ exists: fs.has(p) }),
  }
  const native = {
    rzweb_create_session: () => 1,
    rzweb_close_session: () => { script.calls.push('close'); return script.close },
    rzweb_open_file: (id, path) => {
      script.calls.push('open ' + path)
      if (script.trap) throw new WebAssembly.RuntimeError('unreachable')
      if (script.abort) { arg.onAbort('OOM'); throw new WebAssembly.RuntimeError('Aborted(OOM)') }
      return path.endsWith('/none') ? 0 : script.open
    },
    rzweb_cmd: (id, c) => { if (script.exit) arg.quit(3, new ExitStatus(3)); return script.output ?? '' },
    rzweb_get_last_error: () => 'native says no',
  }
  const m = { FS, ccall() {}, callMain() { return 0 }, cwrap: (n) => native[n] }
  for (const n of script.exports ?? Object.keys(native)) m['_' + n] = () => {}
  return m
}
`

export async function runSimulatedTests({ dist, test }) {
  const scratch = process.env.RZWASI_SCRATCH ?? fileURLToPath(new URL('../.tmp', import.meta.url))
  await mkdir(scratch, { recursive: true })
  const root = await mkdtemp(join(scratch, 'simulated-'))
  let n = 0
  const engine = async (script = {}) => {
    const dir = join(root, String(n++))
    await mkdir(dir)
    await copyFile(join(dist, 'index.mjs'), join(dir, 'index.mjs'))
    await writeFile(join(dir, 'package.json'), '{"type":"module"}')
    await writeFile(join(dir, 'rizin.js'), STUB)
    await writeFile(join(dir, 'build-info.mjs'), `export const BUILD_INFO = { maxSessions: 8, jsdec: {}, exportedFunctions: [
      'rzweb_create_session', 'rzweb_close_session', 'rzweb_open_file', 'rzweb_cmd', 'rzweb_get_last_error'] }`)
    const stub = await import(pathToFileURL(join(dir, 'rizin.js')))
    Object.assign(stub.script, script)
    const { initRzwasi } = await import(pathToFileURL(join(dir, 'index.mjs')))
    return { script: stub.script, init: initRzwasi }
  }
  const bytes = Uint8Array.of(1)
  const files = (script) => [...script.fs].filter((f) => f.startsWith('/work/.rzwasi/')).sort()
  try {
    await test('simulated: a failed native open releases both files and blocks the session', async () => {
      const { script, init } = await engine()
      const s = (await init()).createSession()
      s.openBytes('/work/a', bytes)
      script.open = 0
      script.calls.length = 0
      const e = assert.throws('OPEN_FAILED', () => s.openBytes('/work/b', bytes))
      assert(e.message.includes('native says no'), 'last_error is lost')
      assert.equal(script.calls.map((c) => c.split(' ')[0]), ['open', 'open', 'unlink', 'unlink'], 'native release happens before unlink')
      assert.equal(files(script), ['/work/.rzwasi/s1'], 'files')
      assert.throws('NO_FILE', () => s.cmd('s'))
      assert.throws('NO_FILE', () => s.analyzeAll())
      script.open = 1
      s.openBytes('/work/c', bytes)
      s.cmd('s')
      s.close()
      assert.equal(files(script), [], 'files after close')
    })
    await test('simulated: a full MEMFS keeps the previous file open', async () => {
      const { script, init } = await engine()
      const s = (await init()).createSession()
      s.openBytes('/work/a', bytes)
      script.diskFull = true
      assert.throws('FILESYSTEM', () => s.openBytes('/work/b', bytes))
      assert.equal(s.cmd('s'), '', 'previous file')
      assert.equal(files(script).length, 3, 'only session dir, open dir and file')
    })
    await test('simulated: traps, aborts and exit() kill the runtime for good', async () => {
      for (const [script, code] of [[{ trap: true }, 'ENGINE_CRASHED'], [{ abort: true }, 'ABORTED']]) {
        const { init } = await engine(script)
        const rt = await init()
        const s = rt.createSession()
        assert.throws(code, () => s.openBytes('/work/a', bytes))
        assert.throws('RUNTIME_DEAD', () => rt.createSession())
        s.close()
        assert.throws('SESSION_CLOSED', () => s.cmd(''))
      }
      const { init } = await engine({ exit: true })
      const s = (await init()).createSession()
      assert.throws('ENGINE_CRASHED', () => s.cmd('q'))
      assert.equal(process.exitCode, undefined, 'process.exitCode')
    })
    await test('simulated: refused close is reported once', async () => {
      const { script, init } = await engine({ close: 0 })
      const s = (await init()).createSession()
      assert.throws('ABI_MISMATCH', () => s.close())
      s.close()
      assert.equal(script.calls, ['close'], 'native close calls')
    })
    await test('simulated: missing exports and unexpected JSON shapes', async () => {
      const broken = await engine({ exports: ['rzweb_cmd'] })
      await assert.rejects('ABI_MISMATCH', broken.init())
      const { script, init } = await engine()
      const s = (await init()).createSession()
      s.openBytes('/work/a', bytes)
      for (const output of ['{}', '[1]', '[{"offset":-1}]', '[{"from":1,"to":"x","type":"CALL"}]', '[{"from":18446744073709551616,"to":1,"type":"CALL"}]']) {
        script.output = output
        assert.throws('UNEXPECTED_SHAPE', () => s.getXrefsTo(1), output)
      }
      script.output = '[{"offset":1,"name":"f"}]'
      assert.throws('UNEXPECTED_SHAPE', () => s.listFunctions())
      script.output = '{"a":"18446744073709551615 \\\\\\" 9007199254740993","b":[9007199254740993,-9007199254740993,1.5e3,9007199254740991]}'
      assert.equal(s.cmdJson('x'), { a: '18446744073709551615 \\" 9007199254740993', b: [9007199254740993n, -9007199254740993n, 1500, 9007199254740991] }, 'exact integers')
      script.output = '{"addr":9007199254740993,"name":"\\u0001bigint:0:42","more":"\\u0001\\u0062igint\\u003a1\\u003a42","two":"\\u0001bigint:2:","prefix":"x\\u0001bigint:3:99","escaped":"\\\\u0001bigint:4:42","\\u0001bigint:5:":9007199254740993}'
      assert.equal(s.cmdJson('x'), {
        addr: 9007199254740993n,
        name: '\u0001bigint:0:42',
        more: '\u0001bigint:1:42',
        two: '\u0001bigint:2:',
        prefix: 'x\u0001bigint:3:99',
        escaped: '\\u0001bigint:4:42',
        '\u0001bigint:5:': 9007199254740993n,
      }, 'escaped bigint tag stays string')
      script.output = '{"name":"\\u0001bigint:0:42"}'
      assert.equal(s.cmdJson('x'), { name: '\u0001bigint:0:42' }, 'escaped bigint tag without bigints')
      script.output = '{"addr":9007199254740993,"bad":"\\x"}'
      assert.throws('INVALID_JSON', () => s.cmdJson('x'), 'invalid escape with bigint')
      script.output = '[09007199254740993]'
      assert.throws('INVALID_JSON', () => s.cmdJson('x'), 'leading zero with bigint')
      script.output = '[-09007199254740993]'
      assert.throws('INVALID_JSON', () => s.cmdJson('x'), 'negative leading zero with bigint')
      script.output = '{9007199254740993:1}'
      assert.throws('INVALID_JSON', () => s.cmdJson('x'), 'unquoted bigint object key')
      const pad = '\u0001bigint:' + ':'.repeat(10_000)
      script.output = JSON.stringify({ pad, addrs: Array(100).fill('PLACEHOLDER') }).replaceAll('"PLACEHOLDER"', '9007199254740993')
      const realParse = JSON.parse
      let maxSourceLength = 0
      JSON.parse = function (text, reviver) {
        if (typeof text === 'string' && text.length > maxSourceLength) maxSourceLength = text.length
        return realParse.call(this, text, reviver)
      }
      let parsed
      try { parsed = s.cmdJson('x') } finally { JSON.parse = realParse }
      assert(maxSourceLength < script.output.length + 3000, `transformed JSON grew too much: ${script.output.length} -> ${maxSourceLength}`)
      assert(parsed.pad === pad && parsed.addrs.length === 100 && parsed.addrs.every((v) => v === 9007199254740993n), 'long colon run kept intact')
    })
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}
