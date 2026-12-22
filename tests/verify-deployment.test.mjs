#!/usr/bin/env node
// Loopback self-test for scripts/verify-deployment.mjs.
// Usage: node tests/verify-deployment.test.mjs [release-directory]
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { extname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { verifyDeployment } from '../scripts/verify-deployment.mjs'

const here = fileURLToPath(new URL('.', import.meta.url))
const root = resolve(here, '..')
const dist = resolve(process.argv[2] ?? join(root, 'dist'))
const manifest = JSON.parse(await readFile(join(dist, 'manifest.json'), 'utf8'))
const TYPES = {
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.wasm': 'application/wasm',
  '.json': 'application/json',
  '.md': 'text/markdown; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.ts': 'text/plain; charset=utf-8',
  '.mts': 'text/plain; charset=utf-8',
  '.xz': 'application/x-xz',
}

let mode = 'good'
const server = createServer(async (req, res) => {
  const { pathname } = new URL(req.url, 'http://127.0.0.1')
  const cors = mode === 'bad-cors' ? {} : { 'access-control-allow-origin': 'https://app.example' }
  if (pathname.startsWith('/rzwasi/dist/')) {
    const rel = pathname.slice('/rzwasi/dist/'.length)
    if (rel === 'manifest.json' && mode === 'not-ready') {
      const bad = { ...manifest, licensing: { ...manifest.licensing, release_ready: false } }
      return res.writeHead(200, { 'content-type': 'application/json', ...cors }).end(JSON.stringify(bad))
    }
    if (rel === 'manifest.json' && mode === 'dup-artifact') {
      const bad = { ...manifest, artifacts: [...manifest.artifacts, manifest.artifacts[0]] }
      return res.writeHead(200, { 'content-type': 'application/json', ...cors }).end(JSON.stringify(bad))
    }
    if (rel === 'manifest.json' && mode === 'unsafe-artifact') {
      const bad = { ...manifest, artifacts: [...manifest.artifacts, { path: '../escape', bytes: 0, sha256: '0'.repeat(64) }] }
      return res.writeHead(200, { 'content-type': 'application/json', ...cors }).end(JSON.stringify(bad))
    }
    if (rel === 'licenses/spdx/MIT.txt' && mode === 'missing-license-file') {
      return res.writeHead(404).end('not found')
    }
    try {
      let body = await readFile(join(dist, rel))
      let type = TYPES[extname(rel)] ?? 'application/octet-stream'
      if (rel === 'rizin.wasm' && mode === 'bad-mime') type = 'application/octet-stream'
      if (rel === 'LICENSE' && mode === 'bad-hash') body = Buffer.from('tampered')
      if (rel === 'licenses/components/zlib-1.3.2.txt' && mode === 'bad-license-hash') body = Buffer.from('tampered')
      return res.writeHead(200, { 'content-type': type, ...cors }).end(body)
    } catch {
      return res.writeHead(404).end('not found')
    }
  }
  if (pathname === `/rzwasi/${manifest.source_package.path}` || pathname === '/cdn/source.tar.xz') {
    if (mode === 'missing-source' && pathname.startsWith('/rzwasi/')) return res.writeHead(404).end('missing')
    if (mode === 'bad-source') return res.writeHead(200, { 'content-type': 'application/x-xz', ...cors }).end('corrupt')
    const body = await readFile(join(root, manifest.source_package.path))
    return res.writeHead(200, { 'content-type': 'application/x-xz', ...cors }).end(body)
  }
  res.writeHead(404).end('not found')
})

await new Promise((r) => server.listen(0, '127.0.0.1', r))
const origin = `http://127.0.0.1:${server.address().port}`
let passed = 0
const test = async (name, fn) => {
  await fn()
  passed++
  console.log(`PASS ${name}`)
}

try {
  await test('accepts compliant deployment with CORS check', async () => {
    mode = 'good'
    const res = await verifyDeployment({
      baseUrl: `${origin}/rzwasi/`,
      distUrl: null,
      sourceUrl: null,
      checkCors: 'https://app.example',
      timeoutMs: 30_000,
    })
    assert.equal(res.checks.length, 1 + manifest.artifacts.length + 1)
  })

  await test('accepts separately hosted source archive via --source-url', async () => {
    mode = 'missing-source'
    const res = await verifyDeployment({
      baseUrl: null,
      distUrl: `${origin}/rzwasi/dist/`,
      sourceUrl: `${origin}/cdn/source.tar.xz`,
      checkCors: null,
      timeoutMs: 30_000,
    })
    assert.equal(res.sourceUrl, `${origin}/cdn/source.tar.xz`)
  })

  for (const [failMode, pattern] of [
    ['not-ready', /release_ready/],
    ['dup-artifact', /twice/],
    ['unsafe-artifact', /unsafe/],
    ['bad-mime', /application\/wasm/],
    ['bad-hash', /mismatch/],
    ['missing-license-file', /HTTP 404.*licenses\/spdx\/MIT\.txt/],
    ['bad-license-hash', /licenses\/components\/zlib-1\.3\.2\.txt mismatch/],
    ['missing-source', /HTTP 404/],
    ['bad-source', /source archive mismatch/],
    ['bad-cors', /CORS/],
  ]) {
    await test(`rejects ${failMode}`, async () => {
      mode = failMode
      await assert.rejects(
        verifyDeployment({
          baseUrl: `${origin}/rzwasi/`,
          distUrl: null,
          sourceUrl: null,
          checkCors: failMode === 'bad-cors' ? 'https://app.example' : null,
          timeoutMs: 30_000,
        }),
        pattern,
      )
    })
  }
} finally {
  server.closeAllConnections()
  server.close()
}

console.log(`${passed} passed, 0 failed`)
