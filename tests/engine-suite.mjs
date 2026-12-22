// Assertions shared by Node and the browser Worker. No Node built-ins here.
import { buildElf } from './fixture.mjs'

export function createReporter(print) {
  const state = { passed: 0, failed: 0 }
  return {
    state,
    note: (text) => print(`     ${text}`),
    async test(name, fn) {
      try {
        await fn()
        state.passed++
        print(`ok   ${name}`)
      } catch (error) {
        state.failed++
        const msg = String(error?.message ?? error)
        const detail = error?.stack && error.stack.includes(msg) ? error.stack : `${msg}\n${error?.stack ?? ''}`
        print(`FAIL ${name}: ${detail}`)
      }
    },
  }
}

const show = (v) => JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? `0x${x.toString(16)}` : x))

export const assert = Object.assign((ok, message) => { if (!ok) throw new Error(message ?? 'assertion failed') }, {
  equal(got, want, what = 'value') {
    if (show(got) !== show(want)) throw new Error(`${what}: got ${show(got)}, want ${show(want)}`)
  },
  throws(code, fn, what = 'call') {
    let error
    try { fn() } catch (e) { error = e }
    if (!error) throw new Error(`${what}: did not throw ${code}`)
    if (error.code !== code) throw new Error(`${what}: threw ${error.code} (${error.message}), want ${code}`)
    return error
  },
  async rejects(code, promise, what = 'promise') {
    let error
    try { await promise } catch (e) { error = e }
    if (!error) throw new Error(`${what}: did not reject with ${code}`)
    if (error.code !== code) throw new Error(`${what}: rejected with ${error.code} (${error.message}), want ${code}`)
    return error
  },
})

const hex = (v) => `0x${v.toString(16)}`

/** The full expected analysis of one fixture; shared by several tests. */
export function assertAnalysis(session, expected, note = () => {}) {
  const info = session.cmdJson('iIj')
  assert.equal([info.bintype, info.class, info.bits, info.arch, info.endian], ['elf', 'ELF64', 64, 'x86', 'LE'], 'iIj')
  session.analyzeAll()
  const functions = session.listFunctions()
  for (const [address, size] of [[expected.entry, expected.entrySize], [expected.callee, expected.calleeSize]]) {
    const f = functions.find((x) => x.address === address)
    assert(f, `aflj has no function at ${hex(address)}: ${show(functions.map((x) => x.address))}`)
    assert.equal([f.size, f.realSize], [size, size], `size of ${f.name}`)
    note(`${f.name} @ ${hex(f.address)} size ${f.size} blocks ${f.basicBlocks}`)
  }
  const isCall = (x) => x.from === expected.callSite && x.to === expected.callee && x.type === 'CALL'
  const to = session.getXrefsTo(expected.callee)
  const from = session.getXrefsFrom(expected.callSite)
  assert(to.some(isCall), `axtj lacks the call: ${show(to)}`)
  assert(from.some(isCall), `axfj lacks the call: ${show(from)}`)
  assert.equal(session.getXrefsTo(expected.callSite), [], 'xrefs to an unreferenced address')
  const cfg = session.getFunctionCfg(expected.callee)
  assert.equal(cfg.address, expected.callee, 'cfg entry')
  const key = (e) => `${hex(e.from)}->${hex(e.to)}:${e.kind}`
  assert.equal(cfg.edges.map(key).sort(), expected.cfg.map(key).sort(), 'cfg edges')
  const branch = cfg.blocks.find((b) => b.address === expected.callee)
  assert.equal([branch.jump, branch.fail], [expected.cfg[0].to, expected.cfg[1].to], 'branch successors')
  note(`call ${hex(expected.callSite)} -> ${hex(expected.callee)} in axtj and axfj; edges ${cfg.edges.map(key).join(' ')}`)
}

/** Entries below a MEMFS directory, read through Rizin's own `ls`. */
function list(session, dir) {
  return session.cmd(`ls ${dir}`).split(/\s+/).filter(Boolean)
    .map((p) => p.replace(`${dir}/`, '')).filter((p) => p !== './' && p !== '../').sort()
}

export async function runEngineSuite({ api, load, test, note, expectJsdec = false }) {
  const { initRzwasi, RzwasiError, LIMITS } = api
  const normal = buildElf()
  const kernel = buildElf(0xffff_ffff_8000_0000n)
  const stderr = []
  const rt = await initRzwasi({ ...load, onStderr: (l) => stderr.push(l) })
  let s

  await test('info() reports build identity and real exports', () => {
    const info = rt.info()
    assert(/^[0-9a-f]{40}$/.test(info.rzwasiCommit) && /^[0-9a-f]{40}$/.test(info.rizinCommit), 'commits')
    assert(/^\d+\.\d+\.\d+$/.test(info.rizinVersion), 'version')
    for (const name of info.exportedFunctions) assert(info.runtimeExports.includes(name), `${name} is not exported`)
    assert(info.exportedFunctions.length >= 14, 'export list')
    assert.equal(info.jsdec.enabled, expectJsdec, 'jsdec')
    assert(Object.isFrozen(info) && Object.isFrozen(info.jsdec), 'info is mutable')
    note(`${info.rzwasiRef} ${info.rzwasiCommit.slice(0, 12)}, Rizin ${info.rizinVersion}, ${info.runtimeExports.length} C exports`)
  })

  await test('analysis of the ELF64 fixture', () => {
    s = rt.createSession()
    const input = normal.bytes.slice()
    s.openBytes('/work/test.elf', input)
    assert.equal(input.byteLength, normal.bytes.byteLength, 'input was detached')
    assertAnalysis(s, normal.expected, note)
  })

  await test('addresses above 2^53 stay exact', () => {
    s.openBytes('/work/vmlinux', kernel.bytes)
    assertAnalysis(s, kernel.expected, note)
    const raw = s.cmdJson('aflj')
    assert.equal(typeof raw[0].offset, 'bigint', 'cmdJson large integer')
    assert.equal(typeof raw[0].size, 'number', 'cmdJson small integer')
    for (const form of [kernel.expected.callee, hex(kernel.expected.callee), kernel.expected.callee.toString()]) {
      assert.equal(s.getXrefsTo(form).length, 1, `address form ${typeof form}`)
    }
  })

  await test('bad JSON is rejected with a bounded message', () => {
    assert.throws('INVALID_JSON', () => s.cmdJson(''), 'blank')
    assert.throws('INVALID_JSON', () => s.cmdJson('no_such_command_xyz'), 'unknown command')
    const e = assert.throws('INVALID_JSON', () => s.cmdJson('px 4096'), 'text output')
    assert(e instanceof RzwasiError && e.message.length < 400, `message has ${e.message.length} characters`)
    assert.equal(s.cmd('no_such_command_xyz'), '', 'cmd with empty output')
  })

  await test('invalid addresses never reach the engine', () => {
    const bad = [-1, 1.5, NaN, Infinity, 2 ** 53, -1n, 1n << 64n, '', ' 1', '0x', '0X10', '1e3', '-1', '01', '18446744073709551616',
      '0x10000000000000000', '0x1; !ls', '1\n', 'entry0', null, undefined, {}, [], true]
    for (const value of bad) {
      for (const method of ['getXrefsTo', 'getXrefsFrom', 'getFunctionCfg']) {
        assert.throws('INVALID_ADDRESS', () => s[method](value), `${method}(${String(value)})`)
      }
    }
    assert.equal(s.getXrefsTo('0xffffffffffffffff'), [], 'maximum address')
    assert.throws('NO_FUNCTION', () => s.getFunctionCfg(0x10), 'cfg outside any function')
  })

  await test('unsafe virtual paths are rejected', () => {
    const bad = ['', 'test.elf', '/work', '/work/', '/etc/passwd', '/work/../x', '/work/a/../b', '/work/./a', '/work//a', '/work/a/',
      '/work/a\0b', '/work/a\nb', '/work/a\\b', '/work/.rzwasi/x', '/workx/a', '/work/\u202eelf', '/work/e\u0301', '/work/ a',
      '/work/' + 'a'.repeat(256), '/work/' + 'a/'.repeat(600) + 'a', 7, null]
    for (const path of bad) assert.throws('INVALID_PATH', () => s.openBytes(path, normal.bytes), JSON.stringify(path))
    assert.equal(s.listFunctions().length, 2, 'the open file survives rejected paths')
    s.openBytes('/work/dir/한글 이름 (1);!x.elf', normal.bytes)
    assertAnalysis(s, normal.expected)
  })

  await test('invalid arguments', () => {
    assert.throws('INVALID_ARGUMENT', () => s.openBytes('/work/a', [1, 2]), 'array as bytes')
    assert.throws('INVALID_ARGUMENT', () => s.openBytes('/work/a', normal.bytes, { writeMode: 1 }), 'writeMode')
    assert.throws('INVALID_ARGUMENT', () => s.cmd('a\0b'), 'NUL in command')
    assert.throws('INVALID_ARGUMENT', () => s.cmd('x'.repeat(LIMITS.commandChars + 1)), 'long command')
  })

  await test('reopen replaces the file and removes the old one', () => {
    s.openBytes('/work/one.elf', normal.bytes)
    const before = list(s, '/work/.rzwasi/s1')
    s.openBytes('/work/two.elf', kernel.bytes)
    const after = list(s, '/work/.rzwasi/s1')
    assert(before.length === 1 && after.length === 1 && before[0] !== after[0], `${before} -> ${after}`)
    assert.equal(list(s, `/work/.rzwasi/s1/${after[0].replace('/', '')}`), ['two.elf'], 'private directory')
    assertAnalysis(s, kernel.expected)
  })

  await test('empty and malformed input, then a valid file', () => {
    assert.throws('EMPTY_INPUT', () => s.openBytes('/work/empty', new Uint8Array()))
    assert.equal(s.listFunctions().length, 2, 'previous file still open')
    for (const bytes of [Uint8Array.of(0), Uint8Array.of(0x7f, 0x45, 0x4c, 0x46), normal.bytes.slice(0, 70), new Uint8Array(4096).fill(0xff)]) {
      try {
        s.openBytes('/work/bad.bin', bytes)
        s.analyzeAll()
        assert(Array.isArray(s.listFunctions()), 'functions of malformed input')
      } catch (e) {
        if (e.code !== 'OPEN_FAILED') throw e
        assert.throws('NO_FILE', () => s.listFunctions(), 'after a failed open')
      }
    }
    s.openBytes('/work/test.elf', normal.bytes)
    assertAnalysis(s, normal.expected)
  })

  await test('write mode changes only the private copy', () => {
    const input = normal.bytes.slice()
    s.openBytes('/work/w.elf', input, { writeMode: true, ioCache: false })
    s.cmd(`wx 90 @ ${hex(normal.expected.entry)}`)
    assert.equal(s.cmd(`p8 1 @ ${hex(normal.expected.entry)}`).trim(), '90', 'patched byte')
    assert.equal(input, normal.bytes, 'caller bytes')
    s.openBytes('/work/r.elf', input)
    assert.equal(s.cmd(`p8 1 @ ${hex(normal.expected.entry)}`).trim(), '48', 'fresh copy')
  })

  await test('two live sessions with the same logical filename', () => {
    const a = rt.createSession()
    const b = rt.createSession()
    a.openBytes('/work/test.elf', normal.bytes)
    b.openBytes('/work/test.elf', kernel.bytes)
    assertAnalysis(a, normal.expected)
    assertAnalysis(b, kernel.expected)
    assertAnalysis(a, normal.expected)
    b.close() // the newer core owned the shared console state
    assert.equal(a.cmd('afl~:0').includes('entry0'), true, 'numeric grep after the newer session closed')
    assertAnalysis(a, normal.expected)
    a.openBytes('/work/test.elf', kernel.bytes)
    assertAnalysis(a, kernel.expected)
    a.close()
  })

  await test('close is idempotent and survives slot reuse', () => {
    const old = rt.createSession()
    old.openBytes('/work/test.elf', normal.bytes)
    old.close()
    old.close()
    old.free()
    const reuse = rt.createSession() // takes the slot just released
    reuse.openBytes('/work/test.elf', kernel.bytes)
    for (const call of [() => old.cmd('iIj'), () => old.cmdJson('iIj'), () => old.openBytes('/work/a', normal.bytes), () => old.analyzeAll(),
      () => old.listFunctions(), () => old.getXrefsTo(0), () => old.getXrefsFrom(0), () => old.getFunctionCfg(0)]) {
      assert.throws('SESSION_CLOSED', call, 'stale session')
    }
    old.close()
    assertAnalysis(reuse, kernel.expected)
    reuse.free()
    assert.throws('SESSION_CLOSED', () => reuse.cmd(''), 'after free')
  })

  await test('exhaustion of the session slots', () => {
    const open = []
    for (let i = 1; i < LIMITS.sessions; i++) open.push(rt.createSession()) // `s` holds one slot
    assert.throws('SESSION_LIMIT', () => rt.createSession(), `session ${LIMITS.sessions + 1}`)
    open.pop().close()
    const again = rt.createSession()
    again.openBytes('/work/test.elf', normal.bytes)
    assertAnalysis(again, normal.expected)
    again.close()
    open.forEach((x) => x.close())
  })

  await test('24 open/analyze/close cycles leave MEMFS clean', () => {
    for (let i = 0; i < LIMITS.sessions * 3; i++) {
      const x = rt.createSession()
      x.openBytes('/work/test.elf', i % 2 ? normal.bytes : kernel.bytes)
      assertAnalysis(x, i % 2 ? normal.expected : kernel.expected)
      x.close()
    }
    assert.equal(list(s, '/work/.rzwasi'), ['s1/'], 'leftover session directories')
    assert.equal(list(s, '/work'), ['.rzwasi/'], 'leftover files')
    note('only the live session directory is left')
  })

  await test('Symbol.dispose closes the session', () => {
    if (typeof Symbol.dispose !== 'symbol') return note('Symbol.dispose is not available here')
    const x = rt.createSession()
    x[Symbol.dispose]()
    assert.throws('SESSION_CLOSED', () => x.cmd(''))
  })

  await test('callback errors and re-entry do not corrupt the engine', async () => {
    let mode = 'off'
    let seen
    const other = await initRzwasi({ ...load, onStderr: () => {
      if (mode === 'throw') throw new Error('from callback')
      if (mode === 'enter' && !seen) { try { x.cmd('s') } catch (e) { seen = e } }
    } })
    const x = other.createSession()
    mode = 'throw'
    let error
    try { x.openBytes('/work/test.elf', normal.bytes) } catch (e) { error = e }
    assert.equal(error?.message, 'from callback', 'callback error')
    mode = 'enter'
    x.openBytes('/work/test.elf', normal.bytes)
    assert.equal(seen?.code, 'REENTRANT', 're-entry')
    mode = 'off'
    assertAnalysis(x, normal.expected)
    x.close()
  })

  await test('callMain is one-shot and separate from sessions', async () => {
    assert.throws('MIXED_USE', () => rt.callMain(['-v']), 'callMain on a session runtime')
    const lines = []
    const cli = await initRzwasi({ ...load, onStdout: (l) => lines.push(l) })
    assert.throws('INVALID_ARGUMENT', () => cli.callMain('-v'), 'string instead of array')
    const args = ['-v']
    assert.equal(cli.callMain(args), 0, 'exit status of -v')
    assert.equal(args, ['-v'], 'argument array')
    assert(lines.join('\n').includes(rt.info().rizinVersion), `output: ${lines.join('|').slice(0, 200)}`)
    note(lines[0])
    assert.throws('CLI_CONSUMED', () => cli.callMain(['-v']), 'second run')
    assert.throws('MIXED_USE', () => cli.createSession(), 'session on a CLI runtime')
    const failing = await initRzwasi(load)
    assert.equal(failing.callMain(['-q', '/work/missing']), 1, 'exit status for a missing file')
  })

  await test(expectJsdec ? 'jsdec is registered and decompiles the fixture' : 'stock build has no jsdec', () => {
    const names = s.cmdJson('Lcj').map((p) => p.name)
    assert.equal(names.includes('jsdec'), expectJsdec, `core plugins ${names}`)
    if (!expectJsdec) return
    s.openBytes('/work/test.elf', normal.bytes)
    s.analyzeAll()
    const code = s.cmd(`pdd @ ${hex(normal.expected.callee)}`)
    assert(/return|if \(/.test(code), `pdd printed ${JSON.stringify(code.slice(0, 300))}`)
    note(code.replace(/\s+/g, ' ').slice(0, 160))
  })

  await test('options are validated and load failures reject', async () => {
    await assert.rejects('INVALID_OPTION', initRzwasi({ onStdout: 1 }), 'onStdout')
    await assert.rejects('INVALID_OPTION', initRzwasi({ wasmBinary: 'x' }), 'wasmBinary')
    await assert.rejects('INVALID_OPTION', initRzwasi({ wasmUrl: 'http://[' }), 'wasmUrl')
    await assert.rejects('LOAD_FAILED', initRzwasi({ wasmBinary: Uint8Array.of(0, 1, 2, 3) }), 'garbage module')
  })
  s.close()
  return rt.info()
}
