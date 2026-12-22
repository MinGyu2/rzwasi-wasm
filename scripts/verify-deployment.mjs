#!/usr/bin/env node
// Verifies a live HTTP(S) deployment of rzwasi-wasm dist/ and its corresponding source archive.
// Usage: node scripts/verify-deployment.mjs <base-url> [--dist-url URL] [--source-url URL]
//          [--check-cors ORIGIN] [--timeout-ms MS]
import { createHash } from 'node:crypto'
import { resolve } from 'node:path'
import { Readable } from 'node:stream'
import { fileURLToPath } from 'node:url'

const REQUIRED_DIST = [
  'rizin.js', 'rizin.wasm', 'index.mjs', 'index.d.ts', 'index.d.mts', 'build-info.mjs',
  'package.json', 'VERSION', 'LICENSE', 'RIZIN_LICENSE', 'THIRD_PARTY_LICENSES.txt',
  'SOURCE.md', 'MODIFICATIONS.md', 'licenses/GPL-3.0.txt', 'licenses/LGPL-3.0.txt',
  'licenses/components.json',
]
const JS_FILES = new Set(['rizin.js', 'index.mjs', 'build-info.mjs'])
const JS_MIMES = new Set(['text/javascript', 'application/javascript', 'text/ecmascript', 'application/ecmascript'])

function isSafeRelpath(rel) {
  if (typeof rel !== 'string' || !rel || rel.startsWith('/') || rel.includes('\\') || rel.includes('\0')) return false
  return rel.split('/').every((part) => part !== '' && part !== '.' && part !== '..')
}

function parseArgs(argv) {
  let baseUrl = null
  let distUrl = null
  let sourceUrl = null
  let checkCors = null
  let timeoutMs = 60_000
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--dist-url' && argv[i + 1]) distUrl = argv[++i]
    else if (arg === '--source-url' && argv[i + 1]) sourceUrl = argv[++i]
    else if (arg === '--check-cors' && argv[i + 1]) checkCors = argv[++i]
    else if (arg === '--timeout-ms' && argv[i + 1]) timeoutMs = Number(argv[++i])
    else if (!arg.startsWith('-') && baseUrl === null) baseUrl = arg
    else return { error: `Unknown or incomplete argument: ${arg}` }
  }
  if (!baseUrl && !distUrl) return { error: 'Usage: node scripts/verify-deployment.mjs <base-url> [--dist-url URL] [--source-url URL] [--check-cors ORIGIN] [--timeout-ms MS]' }
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) return { error: '--timeout-ms must be a positive integer' }
  return { baseUrl, distUrl, sourceUrl, checkCors, timeoutMs }
}

const ensureTrailingSlash = (url) => {
  const parsed = new URL(url)
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error(`Unsupported URL scheme: ${parsed.protocol}`)
  if (!parsed.pathname.endsWith('/')) parsed.pathname += '/'
  return parsed
}

const mimeOf = (response) => (response.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase()

function corsAllows(header, origin) {
  if (!header) return false
  const value = header.trim()
  return value === '*' || value === origin
}

async function fetchChecked(url, timeoutMs, origin) {
  const headers = origin ? { Origin: origin } : {}
  const response = await fetch(url, { headers, signal: AbortSignal.timeout(timeoutMs) })
  if (!response.ok) throw new Error(`HTTP ${response.status} for ${url}`)
  if (origin && !corsAllows(response.headers.get('access-control-allow-origin'), origin)) {
    throw new Error(`CORS Access-Control-Allow-Origin (${response.headers.get('access-control-allow-origin') ?? 'missing'}) does not permit ${origin} on ${url}`)
  }
  return response
}

async function digestStream(response) {
  const hash = createHash('sha256')
  let bytes = 0
  if (response.body) {
    for await (const chunk of Readable.fromWeb(response.body)) {
      bytes += chunk.byteLength
      hash.update(chunk)
    }
  }
  return { bytes, sha256: hash.digest('hex') }
}

export async function verifyDeployment(opts) {
  const base = opts.baseUrl ? ensureTrailingSlash(opts.baseUrl) : null
  const dist = opts.distUrl ? ensureTrailingSlash(opts.distUrl) : new URL('dist/', base)
  const checks = []
  const record = (label, detail = '') => checks.push({ label, detail })

  const manifestUrl = new URL('manifest.json', dist)
  const manifestRes = await fetchChecked(manifestUrl, opts.timeoutMs, opts.checkCors)
  const manifest = await manifestRes.json()
  if (manifest?.component !== 'rzwasi-wasm') throw new Error(`Unexpected manifest component: ${manifest?.component}`)
  if (manifest?.licensing?.release_ready !== true) throw new Error('manifest.licensing.release_ready is not true')
  if (!Array.isArray(manifest?.licensing?.unresolved) || manifest.licensing.unresolved.length !== 0) {
    throw new Error(`manifest.licensing.unresolved is non-empty: ${JSON.stringify(manifest?.licensing?.unresolved)}`)
  }
  if (manifest?.build?.use_gpl !== false) throw new Error('manifest.build.use_gpl is not false')
  record('manifest release gate', `release_ready=true, use_gpl=false, ${manifest.licensing.components.length} components`)

  if (!Array.isArray(manifest?.artifacts) || manifest.artifacts.length === 0) {
    throw new Error('manifest.artifacts is missing or empty')
  }
  const listed = new Map()
  for (const entry of manifest.artifacts) {
    if (!entry || !isSafeRelpath(entry.path) || entry.path === 'manifest.json') {
      throw new Error(`manifest.json lists an unsafe artifact path: ${JSON.stringify(entry?.path)}`)
    }
    if (listed.has(entry.path)) throw new Error(`manifest.json lists ${entry.path} twice`)
    if (!Number.isSafeInteger(entry.bytes) || entry.bytes < 0 || !/^[0-9a-f]{64}$/.test(entry.sha256 ?? '')) {
      throw new Error(`manifest.json has an invalid entry for ${entry.path}`)
    }
    listed.set(entry.path, entry)
  }
  for (const rel of REQUIRED_DIST) {
    if (!listed.has(rel)) throw new Error(`manifest.json omits required file: ${rel}`)
  }
  for (const [rel, entry] of [...listed.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const fileUrl = new URL(rel, dist)
    const res = await fetchChecked(fileUrl, opts.timeoutMs, opts.checkCors)
    const mime = mimeOf(res)
    if (rel === 'rizin.wasm' && mime !== 'application/wasm') {
      throw new Error(`${fileUrl} served with Content-Type ${mime || '(missing)'}, expected application/wasm`)
    }
    if (JS_FILES.has(rel) && !JS_MIMES.has(mime)) {
      throw new Error(`${fileUrl} served with Content-Type ${mime || '(missing)'}, expected JavaScript MIME type`)
    }
    const got = await digestStream(res)
    if (got.bytes !== entry.bytes || got.sha256 !== entry.sha256) {
      throw new Error(`${rel} mismatch: got ${got.bytes} bytes / ${got.sha256}, expected ${entry.bytes} bytes / ${entry.sha256}`)
    }
    record(`dist/${rel}`, `${got.bytes} bytes, ${mime || 'no-mime'}`)
  }

  const src = manifest.source_package
  if (!src?.path || !Number.isSafeInteger(src?.bytes) || !/^[0-9a-f]{64}$/.test(src?.sha256 ?? '')) {
    throw new Error('manifest.source_package is missing or malformed')
  }
  const sourceUrl = opts.sourceUrl ? new URL(opts.sourceUrl) : base ? new URL(src.path, base) : null
  if (!sourceUrl) throw new Error('Cannot determine source archive URL; provide <base-url> or --source-url')
  if (!['http:', 'https:'].includes(sourceUrl.protocol)) throw new Error(`Unsupported source URL scheme: ${sourceUrl.protocol}`)
  const srcRes = await fetchChecked(sourceUrl, opts.timeoutMs, opts.checkCors)
  const srcGot = await digestStream(srcRes)
  if (srcGot.bytes !== src.bytes || srcGot.sha256 !== src.sha256) {
    throw new Error(`source archive mismatch: got ${srcGot.bytes} bytes / ${srcGot.sha256}, expected ${src.bytes} bytes / ${src.sha256}`)
  }
  record(src.path, `${srcGot.bytes} bytes, sha256 verified`)

  return { checks, manifestUrl: manifestUrl.href, sourceUrl: sourceUrl.href }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const opts = parseArgs(process.argv.slice(2))
  if (opts.error) {
    console.error(`error: ${opts.error}`)
    process.exit(2)
  }
  try {
    const result = await verifyDeployment(opts)
    for (const { label, detail } of result.checks) {
      console.log(`ok ${label}${detail ? ` (${detail})` : ''}`)
    }
    console.log(`verified ${result.checks.length} checks (${result.sourceUrl})`)
  } catch (error) {
    console.error(`FAIL ${error?.message ?? error}`)
    process.exit(1)
  }
}
