import { test, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { analyzeUrl, AnalysisError } from './analysisApi.js'

const realFetch = globalThis.fetch
afterEach(() => { globalThis.fetch = realFetch })
const respond = (status, body) => async () => ({ ok: status < 300, status, json: async () => { if (body === undefined) throw new Error('not json'); return body } })

test('sends a JSON POST to /api/analyze and returns data', async () => {
  let call
  globalThis.fetch = async (url, init) => { call = { url, init }; return respond(200, { ok: true, data: { normalizedUrl: 'https://example.com/' } })() }
  const data = await analyzeUrl('https://example.com/')
  assert.equal(call.url, '/api/analyze')
  assert.equal(call.init.method, 'POST')
  assert.equal(call.init.headers['Content-Type'], 'application/json')
  assert.deepEqual(JSON.parse(call.init.body), { url: 'https://example.com/' })
  assert.equal(data.normalizedUrl, 'https://example.com/')
})

test('4xx with an API message is "rejected" and keeps the message', async () => {
  globalThis.fetch = respond(422, { ok: false, error: { code: 'non_public_host', message: 'Private address.' } })
  await assert.rejects(analyzeUrl('http://10.0.0.1'), (e) => e instanceof AnalysisError && e.kind === 'rejected' && e.message === 'Private address.' && e.code === 'non_public_host')
})

test('429 is "busy"', async () => {
  globalThis.fetch = respond(429, { ok: false, error: { code: 'rate_limited', message: 'Slow down.' } })
  await assert.rejects(analyzeUrl('https://example.com'), (e) => e.kind === 'busy' && e.message === 'Slow down.')
})

test('5xx, non-JSON bodies and malformed success bodies are "unavailable"', async () => {
  for (const make of [respond(500, { ok: false, error: { code: 'internal_error', message: 'x' } }), respond(502, undefined), respond(200, { ok: true })]) {
    globalThis.fetch = make
    await assert.rejects(analyzeUrl('https://example.com'), (e) => e.kind === 'unavailable')
  }
})

test('network failure is "unavailable"', async () => {
  globalThis.fetch = async () => { throw new TypeError('fetch failed') }
  await assert.rejects(analyzeUrl('https://example.com'), (e) => e.kind === 'unavailable' && e.code === 'network')
})

test('timeout is "unavailable"; caller abort stays an AbortError', async () => {
  globalThis.fetch = (url, { signal }) => new Promise((_, reject) => signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError'))))
  await assert.rejects(analyzeUrl('https://example.com', { timeoutMs: 20 }), (e) => e.kind === 'unavailable' && e.code === 'timeout')
  const ctrl = new AbortController()
  const p = analyzeUrl('https://example.com', { signal: ctrl.signal })
  ctrl.abort()
  await assert.rejects(p, (e) => e.name === 'AbortError')
})
