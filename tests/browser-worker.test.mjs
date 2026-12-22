#!/usr/bin/env node
// Usage: node tests/browser-worker.test.mjs [release-directory]
// Starts a loopback server and a real headless browser; RZWASI_BROWSER selects
// the executable. The profile lives below RZWASI_SCRATCH or the project's .tmp.
import { spawn } from 'node:child_process'
import { createServer } from 'node:http'
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises'
import { dirname, extname, join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const dist = await realpath(resolve(process.argv[2] ?? join(here, '../dist')))
const browser = process.env.RZWASI_BROWSER
if (!browser) {
  console.error('RZWASI_BROWSER is not set: the browser gate cannot run')
  process.exit(4)
}
const jsdec = process.env.RZWASI_EXPECT_JSDEC ?? (JSON.parse(await readFile(join(dist, 'manifest.json'), 'utf8')).jsdec_enabled ? '1' : '0')
const BASE = '/nested/app/v1/'
const roots = { dist, examples: resolve(here, '../examples'), tests: here, browser: join(here, 'browser') }
const TYPES = { '.js': 'text/javascript', '.mjs': 'text/javascript', '.wasm': 'application/wasm', '.html': 'text/html; charset=utf-8', '.json': 'application/json' }

const requests = []
const crossRequests = []
let finish
const finished = new Promise((r) => { finish = r })

const markerGlue = async () => Buffer.concat([
  await readFile(join(dist, 'rizin.js')),
  Buffer.from('\nglobalThis.__rzwasiGlueReplaced = (globalThis.__rzwasiGlueReplaced ?? 0) + 1;\n'),
])

const crossServer = createServer(async (req, res) => {
  const send = (status, type, body) => {
    crossRequests.push({ path: req.url, status, type: type.split(';')[0] })
    res.writeHead(status, {
      'content-type': type,
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'access-control-allow-origin': '*',
    }).end(body)
  }
  try {
    const { pathname } = new URL(req.url, 'http://x')
    if (pathname === '/own/rizin.js') return send(200, 'text/javascript', await markerGlue())
    if (pathname === '/own/rizin.wasm') return send(200, 'application/wasm', await readFile(join(dist, 'rizin.wasm')))
    send(404, 'text/plain', 'not found')
  } catch {
    send(404, 'text/plain', 'not found')
  }
})
await new Promise((r) => crossServer.listen(0, '127.0.0.1', r))
const crossGlueUrl = `http://127.0.0.1:${crossServer.address().port}/own/rizin.js`

const server = createServer(async (req, res) => {
  const send = (status, type, body) => {
    requests.push({ path: req.url, status, type: type.split(';')[0] })
    res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }).end(body)
  }
  try {
    const { pathname } = new URL(req.url, 'http://x')
    if (pathname === '/__requests') return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(requests))
    if (pathname === '/__cross_requests') return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(crossRequests))
    if (pathname === '/__result') {
      let body = ''
      for await (const chunk of req) body += chunk
      res.writeHead(204).end()
      return finish(JSON.parse(body))
    }
    const wasm = () => readFile(join(dist, 'rizin.wasm'))
    if (pathname === '/alias/engine.wasm' || pathname === '/alias/rizin.wasm') return send(200, 'application/wasm', await wasm())
    if (pathname === '/replacement/rizin.js' || pathname === '/replacement-no-wasm/rizin.js') return send(200, 'text/javascript', await markerGlue())
    if (pathname === '/replacement/rizin.wasm') return send(200, 'application/wasm', await wasm())
    if (pathname === '/wrong-mime/rizin.wasm') return send(200, 'application/octet-stream', await wasm())
    if (pathname === '/broken/rizin.wasm') return send(200, 'application/wasm', '<!doctype html>')
    if (pathname === '/dropped/rizin.wasm') return req.socket.destroy()
    if (pathname.startsWith(BASE)) {
      const [top, ...rest] = decodeURIComponent(pathname.slice(BASE.length)).split('/')
      const file = Object.hasOwn(roots, top) && resolve(roots[top], ...rest)
      if (file && file.startsWith(roots[top] + sep)) return send(200, TYPES[extname(file)] ?? 'text/plain', await readFile(file))
    }
    send(404, 'text/plain', 'not found')
  } catch {
    send(404, 'text/plain', 'not found')
  }
})
await new Promise((r) => server.listen(0, '127.0.0.1', r))
const target = `http://127.0.0.1:${server.address().port}${BASE}browser/index.html?jsdec=${jsdec}&crossGlueUrl=${encodeURIComponent(crossGlueUrl)}`

const scratch = process.env.RZWASI_SCRATCH ?? fileURLToPath(new URL('../.tmp', import.meta.url))
await mkdir(scratch, { recursive: true })
const profile = await mkdtemp(join(scratch, 'browser-'))
const firefox = /firefox/.test(browser)
if (firefox) {
  // No update, telemetry or remote-settings traffic. Loopback stays reachable.
  const prefs = {
    'app.update.enabled': false, 'app.normandy.enabled': false, 'browser.aboutwelcome.enabled': false, 'browser.shell.checkDefaultBrowser': false,
    'browser.safebrowsing.malware.enabled': false, 'browser.safebrowsing.phishing.enabled': false, 'browser.startup.homepage_override.mstone': 'ignore',
    'datareporting.healthreport.uploadEnabled': false, 'datareporting.policy.dataSubmissionEnabled': false, 'extensions.update.enabled': false,
    'network.captive-portal-service.enabled': false, 'network.connectivity-service.enabled': false, 'services.settings.server': 'data:,',
    'toolkit.telemetry.enabled': false, 'toolkit.telemetry.server': '', 'media.gmp-manager.updateEnabled': false,
  }
  await writeFile(join(profile, 'user.js'), Object.entries(prefs).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});\n`).join(''))
}
const args = firefox ? ['--headless', '--no-remote', '--new-instance', '--profile', profile, target]
  : ['--headless=new', `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check', '--disable-background-networking', '--disable-gpu', target]
let stderr = ''
// Browsers also write to the home, cache and runtime directories.
const env = { ...process.env, HOME: profile, TMPDIR: profile, XDG_CACHE_HOME: profile, XDG_CONFIG_HOME: profile, XDG_DATA_HOME: profile, XDG_STATE_HOME: profile, XDG_RUNTIME_DIR: profile }
const child = spawn(browser, args, { stdio: ['ignore', 'ignore', 'pipe'], detached: true, env })
child.stderr.on('data', (d) => { stderr = (stderr + d).slice(-4000) })
const exited = new Promise((r) => child.on('close', (code) => r({ failed: 1, passed: 0, lines: [`FAIL browser exited early with ${code}`, stderr] })))
const late = new Promise((r) => setTimeout(r, 180_000, { failed: 1, passed: 0, lines: ['FAIL no result within 180 s', stderr] }).unref())

const result = await Promise.race([finished, exited, late])
try { process.kill(-child.pid, 'SIGTERM') } catch { /* already gone */ }
await Promise.race([exited, new Promise((r) => setTimeout(r, 5000).unref())])
try { process.kill(-child.pid, 'SIGKILL') } catch { /* already gone */ }
server.closeAllConnections()
server.close()
crossServer.closeAllConnections()
crossServer.close()
await rm(profile, { recursive: true, force: true, maxRetries: 5 })

console.log(`${result.userAgent ?? browser}\n${result.lines.join('\n')}\n${result.passed} passed, ${result.failed} failed`)
const ok = result.failed === 0 && result.passed >= 20
if (process.env.RZWASI_RESULT) await writeFile(process.env.RZWASI_RESULT, JSON.stringify({ ok, passed: result.passed, failed: result.failed, engine: result.userAgent }))
process.exit(ok ? 0 : 1)
