#!/usr/bin/env node
// Usage: node tests/types.test.mjs [release-directory]
// Type-checks a strict consumer against the shipped declarations.
import { spawnSync } from 'node:child_process'
import { mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { assert, createReporter } from './engine-suite.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const dist = await realpath(resolve(process.argv[2] ?? join(here, '../dist')))
const tsc = process.env.RZWASI_TSC ?? join(here, '../.emsdk/typescript/lib/tsc.js')
const { test, note, state } = createReporter((line) => console.log(line))
const scratch = process.env.RZWASI_SCRATCH ?? fileURLToPath(new URL('../.tmp', import.meta.url))
await mkdir(scratch, { recursive: true })
const dir = await mkdtemp(join(scratch, 'types-'))

const consumer = (specifier) => `
import { initRzwasi, RzwasiError, LIMITS } from '${specifier}'
import type { Address, CfgEdge, FunctionCfg, FunctionInfo, InitOptions, RuntimeInfo, RzwasiRuntime, RzwasiSession, Xref } from '${specifier}'

const options: InitOptions = { wasmBinary: new Uint8Array(4), wasmUrl: new URL('https://example.org/x'), glueUrl: './own/rizin.js', locateFile: (p, prefix) => prefix + p, onStdout: (l) => l.length }
const rt: RzwasiRuntime = await initRzwasi(options)
const info: RuntimeInfo = rt.info()
const sha: string = info.rizinCommit
const status: number = rt.callMain(['-v'])
const s: RzwasiSession = rt.createSession()
s.openBytes('/work/a', new Uint8Array(1), { writeMode: false, ioCache: true })
const fns: FunctionInfo[] = s.listFunctions()
const address: bigint = fns[0]!.address
const forms: Address[] = [1, 1n, '0x1']
const refs: Xref[] = [...s.getXrefsTo(address), ...s.getXrefsFrom(forms[0]!)]
const cfg: FunctionCfg = s.getFunctionCfg('0x10')
const edge: CfgEdge | undefined = cfg.edges[0]
const raw: unknown = s.cmdJson('iIj')
const typed = s.cmdJson<{ bits: number }>('iIj').bits.toFixed()
const slots: number = LIMITS.sessions
{ using scoped = rt.createSession(); scoped.cmd('s') }
s.close(); s.free()
try { s.cmd('') } catch (e) { if (e instanceof RzwasiError && e.code === 'SESSION_CLOSED') console.log(e.message) }

// @ts-expect-error bytes must be a Uint8Array
s.openBytes('/work/a', 'text')
// @ts-expect-error there is no loadBin option
s.openBytes('/work/a', new Uint8Array(1), { loadBin: true })
// @ts-expect-error addresses are not objects
s.getXrefsTo({})
// @ts-expect-error addresses are bigint, not number
const wrong: number = fns[0]!.address
// @ts-expect-error unknown error code
new RzwasiError('NOPE', '')
// @ts-expect-error runtime info is read-only
info.rizinVersion = 'x'
export { sha, status, refs, edge, raw, typed, slots, wrong }
`

try {
  await mkdir(join(dir, 'node_modules'))
  await symlink(dist, join(dir, 'node_modules/rzwasi-wasm'))
  await symlink(dist, join(dir, 'dist'))
  await writeFile(join(dir, 'direct.mts'), consumer('./dist/index.mjs'))
  await writeFile(join(dir, 'package.mts'), consumer('rzwasi-wasm'))
  const common = ['--noEmit', '--strict', '--exactOptionalPropertyTypes', '--skipLibCheck', 'false', '--target', 'es2022', '--lib', 'es2022,dom']
  const run = (...args) => spawnSync(process.execPath, [tsc, ...common, ...args], { cwd: dir, encoding: 'utf8' })
  const version = spawnSync(process.execPath, [tsc, '--version'], { encoding: 'utf8' }).stdout.trim()
  await test('strict consumers compile with nodenext and bundler resolution', () => {
    for (const mode of [['--module', 'nodenext'], ['--module', 'esnext', '--moduleResolution', 'bundler']]) {
      const r = run(...mode, 'direct.mts', 'package.mts')
      assert.equal([r.status, r.stdout], [0, ''], mode.join(' '))
    }
    note(`${version}, ./dist/index.mjs and package import`)
  })
  await test('direct .mjs import resolves index.d.mts', () => {
    const r = run('--module', 'nodenext', '--listFiles', 'direct.mts')
    assert(/index\.d\.mts$/m.test(r.stdout), 'index.d.mts was not used')
  })
  await test('every runtime export is declared, and nothing else', async () => {
    const source = await readFile(join(dist, 'index.mjs'), 'utf8')
    const types = await readFile(join(dist, 'index.d.mts'), 'utf8')
    const names = (text, re) => [...text.matchAll(re)].map((m) => m[1]).sort()
    assert.equal(names(types, /^export (?:const|class|function) (\w+)/gm), names(source, /^export (?:async )?(?:const|class|function) (\w+)/gm), 'exports')
    const codes = new Set(names(source, /(?:fail|new RzwasiError)\('([A-Z_]+)'/g).concat(names(source, /code === '([A-Z_]+)'/g), names(source, /return fail\('([A-Z_]+)'/g), 'UNEXPECTED_SHAPE'))
    assert.equal([...codes].sort(), names(types.slice(types.indexOf('RzwasiErrorCode ='), types.indexOf('export class')), /'([A-Z_]+)'/g), 'error codes')
  })
  console.log(`${state.passed} passed, ${state.failed} failed`)
  const ok = state.failed === 0 && state.passed === 3
  if (process.env.RZWASI_RESULT) await writeFile(process.env.RZWASI_RESULT, JSON.stringify({ ok, ...state, engine: `TypeScript ${version}` }))
  process.exitCode = ok ? 0 : 1
} finally {
  await rm(dir, { recursive: true, force: true })
}
