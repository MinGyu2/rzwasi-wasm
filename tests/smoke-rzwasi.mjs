#!/usr/bin/env node
// Usage: node tests/smoke-rzwasi.mjs [release-directory]   (default: ../dist)
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFile, lstat, mkdir, mkdtemp, readFile, readdir, realpath, rm, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { assert, createReporter, runEngineSuite } from './engine-suite.mjs'
import { runSimulatedTests } from './simulated-engine.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const dist = await realpath(resolve(process.argv[2] ?? join(here, '../dist')))
const report = createReporter((line) => console.log(line))
const { test, note, state } = report
const url = (name) => pathToFileURL(join(dist, name))
const REQUIRED = ['rizin.js', 'rizin.wasm', 'index.mjs', 'index.d.ts', 'index.d.mts', 'build-info.mjs', 'package.json', 'VERSION', 'LICENSE',
  'RIZIN_LICENSE', 'THIRD_PARTY_LICENSES.txt', 'SOURCE.md', 'MODIFICATIONS.md', 'licenses/GPL-3.0.txt', 'licenses/LGPL-3.0.txt', 'licenses/components.json', 'manifest.json']

console.log(`Node ${process.version}, ${dist}`)
const manifest = JSON.parse(await readFile(join(dist, 'manifest.json'), 'utf8'))
const wasm = await readFile(join(dist, 'rizin.wasm'))

await test('required files exist and match the manifest', async () => {
  for (const name of REQUIRED) assert((await lstat(join(dist, name))).isFile(), `${name} is not a regular file`)
  const listed = new Map(manifest.artifacts.map((a) => [a.path, a]))
  const found = (await readdir(dist, { recursive: true, withFileTypes: true })).filter((e) => !e.isDirectory())
    .map((e) => join(e.parentPath, e.name).slice(dist.length + 1)).filter((p) => p !== 'manifest.json')
  assert.equal(found.sort(), [...listed.keys()].sort(), 'file list')
  for (const [name, entry] of listed) {
    const data = await readFile(join(dist, name))
    assert.equal([data.length, createHash('sha256').update(data).digest('hex')], [entry.bytes, entry.sha256], name)
  }
  note(`${found.length} payload files, rizin.wasm ${wasm.length} bytes`)
})

await test('metadata agrees across files', async () => {
  const text = (name) => readFile(join(dist, name), 'utf8')
  const { BUILD_INFO } = await import(url('build-info.mjs'))
  assert.equal((await text('VERSION')).trim(), manifest.rizin_version, 'VERSION')
  assert.equal([BUILD_INFO.rzwasiCommit, BUILD_INFO.rizinCommit, BUILD_INFO.rizinVersion, BUILD_INFO.exportedFunctions],
    [manifest.rzwasi_commit, manifest.rizin_commit, manifest.rizin_version, manifest.exported_rzweb_functions], 'build-info')
  assert.equal(await text('index.d.ts'), await text('index.d.mts'), 'declaration copies')
  const pkg = JSON.parse(await text('package.json'))
  assert(pkg.type === 'module' && !pkg.dependencies, 'package.json')
  assert((await text('licenses/GPL-3.0.txt')).includes('END OF TERMS AND CONDITIONS'), 'GPL text')
  assert((await text('licenses/LGPL-3.0.txt')).includes('GNU LESSER GENERAL PUBLIC LICENSE'), 'LGPL text')
})

await test('licensing release gate passes and multi-licensed choices are recorded', async () => {
  const text = (name) => readFile(join(dist, name), 'utf8')
  if (manifest.licensing?.release_ready !== true || !Array.isArray(manifest.licensing?.unresolved) || manifest.licensing.unresolved.length !== 0) {
    throw new Error('Unresolved licensing obligations')
  }
  const components = JSON.parse(await readFile(join(dist, 'licenses/components.json'), 'utf8'))
  assert.equal(components.unresolved, [], 'components.json unresolved')
  for (const c of manifest.licensing.components) {
    if (c.spdx.includes(' OR ')) {
      const choices = c.spdx.split(' OR ').map((s) => s.trim())
      assert(choices.includes(c.selected_spdx), `${c.name} lacks valid selected_spdx`)
    }
  }
  const spdxFiles = await readdir(join(dist, 'licenses/spdx'))
  assert(!spdxFiles.includes('GPL-2.0-only.txt'), 'GPL-2.0-only.txt should not be shipped as an active SPDX license')
  assert(manifest.build?.use_gpl === false, 'build.use_gpl must be false')
  const compNames = new Map(manifest.licensing.components.map((c) => [c.name, c]))
  assert.equal(compNames.get('tree-sitter-icu')?.spdx, 'Unicode-DFS-2016', 'tree-sitter-icu component')
  assert.equal(compNames.get('capstone-musashi')?.spdx, 'MIT', 'capstone-musashi component')
  const icuText = await text('licenses/components/tree-sitter-icu.txt')
  assert(icuText.includes('COPYRIGHT AND PERMISSION NOTICE (ICU 58 and later)') && icuText.includes('1991-2019 Unicode, Inc.'), 'ICU license text')
  const musashiText = await text('licenses/components/capstone-musashi.txt')
  assert(musashiText.includes('MUSASHI') && musashiText.includes('Karl Stenerud') && musashiText.includes('Permission is hereby granted'), 'MUSASHI notice text')
  const notices = await text('THIRD_PARTY_LICENSES.txt')
  assert(notices.includes('1991-2019 Unicode, Inc.') && notices.includes('International Business Machines Corporation and others.'), 'ICU copyright notices in THIRD_PARTY_LICENSES.txt')
  assert(notices.includes('MUSASHI') && notices.includes('1998-2001 Karl Stenerud'), 'MUSASHI notice in THIRD_PARTY_LICENSES.txt')
  assert(components.component_holders?.softfloat?.every((h) => h.includes('California')), 'complete SoftFloat copyright notices')
  assert(components.component_holders?.['tree-sitter-icu']?.some((h) => h.includes('International Business Machines Corporation and others.')), 'complete IBM/ICU copyright notice')
  assert.equal(components.attribution?.unattributed, 0, 'all linked Rizin files must be attributed')
  assert.equal(components.attribution_paths?.unattributed, [], 'no unattributed Rizin files')
  assert(components.attribution?.reuse_toml > 0 && components.attribution?.rzwasi_license > 0, 'REUSE.toml and rzwasi/LICENSE counts')
  assert(components.lgpl_files?.['LGPL-2.1-only']?.includes('librz/hash/algorithms/sm3/sm3.c'), 'SM3 listed under LGPL-2.1-only')
  assert(notices.includes('Rizin file license attribution') && notices.includes('LGPL-2.1 version-mixing inventory'), 'THIRD_PARTY_LICENSES.txt attribution and LGPL-2.1 sections')
  const sourceDoc = await text('SOURCE.md')
  assert(sourceDoc.includes('sources/rizin/subprojects/libmspack') && sourceDoc.includes('sources/rizin/librz/hash/algorithms/sm3'), 'SOURCE.md uncombined LGPL-2.1 paths')
  assert(sourceDoc.includes('Sample Terms of Service clause') && sourceDoc.includes('LGPL-2.1-only'), 'SOURCE.md ToS template and LGPL note')
  for (const doc of [notices, sourceDoc]) assert(/LGPL-2\.1\s+Section 3 lets/.test(doc) && !/cannot be (?:relicensed|upgraded) to/.test(doc), 'LGPL-2.1 Section 3 note')
  note(`${manifest.licensing.components.length} components, release_ready=true`)
})

await test('glue is a browser-safe ES module', async () => {
  const glue = await readFile(join(dist, 'rizin.js'), 'utf8')
  assert(/export default createRizin;/.test(glue), 'no default factory export')
  for (const bad of [/\beval\(/, /new Function\(/, /SharedArrayBuffer/, /module\.exports/, /\bPThread\b/]) assert(!bad.test(glue), `glue contains ${bad}`)
  const m = new WebAssembly.Module(wasm)
  const names = WebAssembly.Module.exports(m).map((e) => e.name)
  assert(!WebAssembly.Module.imports(m).some((i) => i.kind === 'memory'), 'memory is imported')
  note(`${WebAssembly.Module.imports(m).length} imports, ${names.length} exports, memory is private`)
})

await test('raw factory: ABI, ownership and failure sentinels', async () => {
  const { default: createRizin } = await import(url('rizin.js'))
  const quiet = () => {}
  const m = await createRizin({ wasmBinary: wasm, print: quiet, printErr: quiet, noInitialRun: true })
  for (const name of [...manifest.exported_rzweb_functions, 'main', 'malloc', 'free']) assert.equal(typeof m[`_${name}`], 'function', name)
  for (const name of ['FS', 'cwrap', 'ccall', 'callMain']) assert(m[name], name)
  const open = m.cwrap('rzweb_open_file', 'number', ['number', 'string', 'number', 'number'])
  const error = m.cwrap('rzweb_get_last_error', 'string', ['number'])
  const cmd = m.cwrap('rzweb_cmd', 'string', ['number', 'string'])
  const id = m._rzweb_create_session()
  assert.equal(id, 1, 'first id')
  assert.equal(open(id, '/no/such/file', 0, 1), 0, 'open of a missing file')
  assert(error(id).length > 0, 'last_error after a failed open')
  assert.equal(cmd(id, 'no_such_command'), '', 'unknown command')
  assert.equal(error(id), '', 'cmd clears last_error')
  assert.equal([m._rzweb_close_session(id), m._rzweb_close_session(id), m._rzweb_close_session(99)], [1, 0, 0], 'close statuses')
  assert.equal([open(id, '/x', 0, 1), cmd(id, 's'), error(id)], [0, '', ''], 'calls on a closed id')
  assert.equal(m._rzweb_create_session(), 1, 'id reuse')
  const ids = []
  for (let next; (next = m._rzweb_create_session()); ) ids.push(next)
  assert.equal(ids, [2, 3, 4, 5, 6, 7, 8], 'ids until exhaustion')
})

const api = await import(url('index.mjs'))
const padded = new Uint8Array(wasm.length + 96).fill(0xaa)
padded.set(wasm, 32)
const view = padded.subarray(32, 32 + wasm.length) // honours byteOffset and byteLength
await runEngineSuite({ api, load: { wasmBinary: view }, test, note, expectJsdec: process.env.RZWASI_EXPECT_JSDEC === '1' || (!process.env.RZWASI_EXPECT_JSDEC && manifest.jsdec_enabled) })

await test('WASM location: sibling, wasmUrl, locateFile, precedence, failures', async () => {
  const version = async (options) => (await api.initRzwasi(options)).info().rizinVersion
  assert.equal(await version(), manifest.rizin_version, 'default sibling')
  assert.equal(await version({ wasmUrl: url('rizin.wasm') }), manifest.rizin_version, 'URL object')
  assert.equal(await version({ wasmUrl: './rizin.wasm', locateFile: () => './missing' }), manifest.rizin_version, 'wasmUrl beats locateFile')
  const asked = []
  assert.equal(await version({ locateFile: (path, prefix) => (asked.push([path, prefix]), prefix + path) }), manifest.rizin_version, 'locateFile')
  assert.equal(asked, [['rizin.wasm', url('./').href]], 'locateFile calls')
  assert.equal(await version({ wasmBinary: wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.length), wasmUrl: './missing' }), manifest.rizin_version, 'ArrayBuffer beats wasmUrl')
  await assert.rejects('LOAD_FAILED', api.initRzwasi({ wasmUrl: './missing.wasm' }), 'missing file')
  await assert.rejects('INVALID_OPTION', api.initRzwasi({ locateFile: () => 3 }), 'locateFile result')
})

await test('a user can replace rizin.js and rizin.wasm', async () => {
  const scratch = process.env.RZWASI_SCRATCH ?? join(here, '../.tmp')
  await mkdir(scratch, { recursive: true })
  const own = await mkdtemp(join(scratch, 'replacement-'))
  try {
    const glue = await readFile(join(dist, 'rizin.js'), 'utf8')
    await writeFile(join(own, 'package.json'), '{"type":"module"}')
    await writeFile(join(own, 'rizin.js'), `${glue}\nglobalThis.rzwasiReplaced = (globalThis.rzwasiReplaced ?? 0) + 1\n`)
    const glueUrl = pathToFileURL(join(own, 'rizin.js'))
    await assert.rejects('LOAD_FAILED', api.initRzwasi({ glueUrl }), 'no rizin.wasm next to the replacement')
    await copyFile(join(dist, 'rizin.wasm'), join(own, 'rizin.wasm'))
    const session = (await api.initRzwasi({ glueUrl })).createSession()
    session.openBytes('/work/own', Uint8Array.of(0x90, 0xc3))
    assert.equal(session.cmd('p8 2').trim(), '90c3', 'command in the replaced engine')
    session.close()
    assert.equal(globalThis.rzwasiReplaced, 1, 'replacement was loaded')
    await api.initRzwasi({ glueUrl: glueUrl.href, wasmBinary: wasm })
    await assert.rejects('INVALID_OPTION', api.initRzwasi({ glueUrl: 'http://[' }), 'glueUrl')
    await assert.rejects('LOAD_FAILED', api.initRzwasi({ glueUrl: './missing.js' }), 'missing replacement')
  } finally {
    await rm(own, { recursive: true, force: true })
  }
})

await test('modification notices are dated and complete', async () => {
  const text = await readFile(join(dist, 'MODIFICATIONS.md'), 'utf8')
  for (const patch of manifest.build.patches) assert(new RegExp(`^### ${patch}\\n\\nDate: \\d{4}-\\d{2}-\\d{2}$`, 'm').test(text), `${patch} has no dated notice`)
  assert(text.includes(manifest.rzwasi_commit) && text.includes(manifest.rizin_commit), 'commits')
  assert(/Rizin.* is modified.*\d{4}-\d{2}-\d{2}/s.test(text) && text.includes('- librz/cons/cons.c\n'), 'changes to Rizin')
})

await test('imports from outside any package, without touching the host process', async () => {
  const code = `const a = await import(${JSON.stringify(url('index.mjs').href)}); const r = await a.initRzwasi();
    const status = r.callMain(['-q', '/work/missing']); console.log(JSON.stringify([status === 1, process.exitCode ?? null]))`
  const { stdout } = await promisify(execFile)(process.execPath, ['--input-type=module', '-e', code], { cwd: '/' })
  assert.equal(JSON.parse(stdout), [true, null], 'child process')
})

await runSimulatedTests({ dist, test })

console.log(`${state.passed} passed, ${state.failed} failed`)
const ok = state.failed === 0 && state.passed >= 25
if (process.env.RZWASI_RESULT) await writeFile(process.env.RZWASI_RESULT, JSON.stringify({ ok, ...state, engine: `Node ${process.version}` }))
process.exitCode = ok ? 0 : 1
