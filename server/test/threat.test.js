import { test } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { isIP } from 'node:net'
import { createApp } from '../src/app.js'
import {
  createThreatIntel, createVtTransport, VtTransportError, VT_HOST, THREAT_STATUSES, REPORT_STATUSES,
} from '../src/threat/virusTotal.js'

// Every VirusTotal response is a stub. Nothing here calls VirusTotal, uses a real key or uses any quota.
const KEY = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90' // fake test key
const EPOCH = (iso) => Math.floor(Date.parse(iso) / 1000)
const CLEAN = { harmless: 60, malicious: 0, suspicious: 0, undetected: 20, timeout: 0 }
const BAD = { harmless: 50, malicious: 3, suspicious: 1, undetected: 20, timeout: 1, failure: 2 }
const b64 = (s) => Buffer.from(s).toString('base64url')

const domainJson = (id, attributes) => ({ data: { id, type: 'domain', attributes, links: { self: `https://www.virustotal.com/api/v3/domains/${id}` } } })
const urlJson = (attributes, id = 'ab'.repeat(32)) => ({ data: { id, type: 'url', attributes, links: { self: 'http://169.254.169.254/latest' } } })
const domainAttrs = (stats = CLEAN) => ({ last_analysis_stats: stats, last_analysis_date: EPOCH('2026-09-30T08:00:00Z'), reputation: 7 })
const urlAttrs = (stats = CLEAN) => ({ last_analysis_stats: stats, last_analysis_date: EPOCH('2026-10-01T09:30:00Z'), first_submission_date: EPOCH('2025-03-04T00:00:00Z'), reputation: -2 })
const notFound = { status: 404, json: { error: { code: 'NotFoundError', message: 'not found' } } }

function target(href) {
  const url = new URL(href)
  const hostname = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname
  return { url, hostname, ipVersion: isIP(hostname) }
}

// handler(req, kind) -> { status, json } | throws. kind is "domain" or "url".
function setup({ handler, now = '2026-10-02T12:00:00Z', ...opts } = {}) {
  const ctx = { clock: new Date(now), calls: [] }
  const defaultHandler = (req, kind) => ({ status: 200, json: kind === 'domain' ? domainJson(req.path.split('/').pop(), domainAttrs()) : urlJson(urlAttrs()) })
  ctx.handler = handler ?? defaultHandler
  ctx.transport = async (req) => {
    ctx.calls.push(req)
    const kind = req.path.startsWith('/api/v3/domains/') ? 'domain' : req.path.startsWith('/api/v3/urls/') ? 'url' : 'other'
    return ctx.handler(req, kind)
  }
  ctx.intel = createThreatIntel({ apiKey: KEY, transport: ctx.transport, now: () => new Date(ctx.clock), ...opts })
  ctx.advance = (ms) => { ctx.clock = new Date(ctx.clock.getTime() + ms) }
  ctx.run = (href) => ctx.intel.lookup(target(href))
  return ctx
}
const paths = (ctx) => ctx.calls.map((c) => c.path)

// ---------- configuration ----------
test('missing, empty, malformed or disabled configuration: nothing is queried', async () => {
  for (const apiKey of [undefined, '', '   ', 'short', `${KEY}\r\nX-Evil: 1`, 'has space in key 123456789012345678']) {
    const ctx = setup({ apiKey })
    const r = await ctx.run('https://www.example.com/')
    assert.equal(r.status, 'not_configured', String(apiKey))
    assert.ok(['missing_api_key', 'invalid_key_format'].includes(r.reason))
    assert.equal(r.domainReport, null)
    assert.equal(r.urlReport, null)
    assert.deepEqual(r.disclosure.sharedWithProvider, [])
    assert.equal(ctx.calls.length, 0)
    assert.ok(!JSON.stringify(r).includes('Evil'))
  }
  const off = setup({ enabled: false })
  const r = await off.run('https://www.example.com/')
  assert.equal(r.status, 'disabled')
  assert.equal(off.calls.length, 0)
})

// ---------- successful lookups ----------
test('domain report: zero detections is reported as "none_reported", never as safe', async () => {
  const ctx = setup()
  const r = await ctx.run('https://www.shop.example.com/login')
  assert.equal(r.status, 'report_found')
  assert.equal(r.provider.name, 'VirusTotal')
  const d = r.domainReport
  assert.equal(d.status, 'found')
  assert.equal(d.queried, 'example.com') // registrable domain, not the subdomain
  assert.equal(d.providerId, 'example.com')
  assert.equal(d.detections, 'none_reported')
  assert.deepEqual(d.stats, { malicious: 0, suspicious: 0, harmless: 60, undetected: 20, timeout: 0, other: {} })
  assert.equal(d.totalResults, 80)
  assert.equal(d.reputation, 7)
  assert.equal(d.lastAnalysisDate, '2026-09-30T08:00:00.000Z')
  assert.equal(d.firstSubmissionDate, null)
  assert.equal(d.retrievedAt, '2026-10-02T12:00:00.000Z')
  assert.equal(d.fromCache, false)
  assert.match(d.explanation, /Zero detections does not prove a site is safe/)
  assert.ok(paths(ctx).includes('/api/v3/domains/example.com'))
  assert.match(r.explanation, /zero detections does not prove a site is safe/)
})

test('URL report: positive detections are evidence, not proof; unknown categories are kept as provider-supplied', async () => {
  const ctx = setup({ handler: (req, kind) => ({ status: 200, json: kind === 'url' ? urlJson(urlAttrs(BAD)) : domainJson('example.com', domainAttrs()) }) })
  const r = await ctx.run('https://www.example.com/login')
  const u = r.urlReport
  assert.equal(u.status, 'found')
  assert.equal(u.queried, 'https://www.example.com/login')
  assert.equal(u.providerId, 'ab'.repeat(32))
  assert.equal(u.detections, 'reported')
  assert.deepEqual(u.stats, { malicious: 3, suspicious: 1, harmless: 50, undetected: 20, timeout: 1, other: { failure: 2 } })
  assert.equal(u.totalResults, 77)
  assert.equal(u.reputation, -2)
  assert.equal(u.lastAnalysisDate, '2026-10-01T09:30:00.000Z')
  assert.equal(u.firstSubmissionDate, '2025-03-04T00:00:00.000Z')
  assert.match(u.explanation, /3 malicious and 1 suspicious results out of 77/)
  assert.match(u.explanation, /evidence, not proof/)
  assert.doesNotMatch(u.explanation, /is malicious|unsafe|dangerous/i)
  assert.ok(paths(ctx).includes(`/api/v3/urls/${b64('https://www.example.com/login')}`)) // unpadded base64url identifier
  assert.ok(!ctx.calls.some((c) => c.path.includes('=')))
})

test('domain and URL evidence stay separate and are never merged', async () => {
  const ctx = setup({ handler: (req, kind) => ({ status: 200, json: kind === 'domain' ? domainJson('example.com', domainAttrs(CLEAN)) : urlJson(urlAttrs(BAD)) }) })
  const r = await ctx.run('https://example.com/phish')
  assert.equal(r.domainReport.detections, 'none_reported')
  assert.equal(r.urlReport.detections, 'reported')
  assert.notEqual(r.domainReport.providerId, r.urlReport.providerId)
  assert.equal(r.status, 'report_found')
  assert.equal('stats' in r || 'detections' in r || 'totalResults' in r, false) // no combined number at the top level
  assert.equal('score' in r || 'verdict' in r, false)
})

test('no existing report, zero detections, positive detections and failed lookup are four different outcomes', async () => {
  const outcomes = {}
  outcomes.none = (await setup({ handler: () => notFound }).run('https://example.com/a')).domainReport
  outcomes.zero = (await setup().run('https://example.com/a')).domainReport
  outcomes.positive = (await setup({ handler: (req, kind) => ({ status: 200, json: domainJson('example.com', domainAttrs(BAD)) }) }).run('https://example.com/a')).domainReport
  outcomes.failed = (await setup({ handler: () => ({ status: 503, json: null }) }).run('https://example.com/a')).domainReport
  assert.deepEqual(Object.values(outcomes).map((o) => [o.status, o.detections]), [['not_found', null], ['found', 'none_reported'], ['found', 'reported'], ['unavailable', null]])
  assert.equal(outcomes.none.stats, null)
  assert.equal(outcomes.none.totalResults, null)
  assert.match(outcomes.none.explanation, /neither good nor bad news/)
  assert.match(outcomes.none.explanation, /did not request a scan/)
  const top = await setup({ handler: () => notFound }).run('https://example.com/a')
  assert.equal(top.status, 'no_report')
  assert.match(top.explanation, /says nothing about whether the site is safe or unsafe/)
})

test('missing optional provider fields stay null; nothing is invented', async () => {
  const cases = [
    [{ last_analysis_stats: CLEAN }, { reputation: null, lastAnalysisDate: null, detections: 'none_reported' }],
    [{ reputation: 3 }, { stats: null, totalResults: null, detections: 'unknown', reputation: 3 }], // report without counts
    [{ last_analysis_stats: { malicious: 2, harmless: 5 } }, { detections: 'reported', totalResults: 7 }],
    [{ last_analysis_stats: { harmless: 5 } }, { detections: 'unknown' }], // can not claim "none" without malicious and suspicious counts
    [{ last_analysis_stats: { malicious: 0, harmless: 5 } }, { detections: 'unknown' }],
    [{ last_analysis_stats: { malicious: 'many', suspicious: -1, harmless: 1.5 } }, { stats: null, detections: 'unknown' }], // garbage counts ignored
    [{ last_analysis_stats: CLEAN, last_analysis_date: 'yesterday', reputation: 'good' }, { lastAnalysisDate: null, reputation: null }],
    [{ last_analysis_stats: CLEAN, last_analysis_date: 4_102_444_800 }, { lastAnalysisDate: null }], // implausible future date
    [{}, { stats: null, detections: 'unknown', lastAnalysisDate: null, reputation: null }],
  ]
  for (const [attrs, expected] of cases) {
    const d = (await setup({ handler: () => ({ status: 200, json: domainJson('example.com', attrs) }) }).run('https://example.com/')).domainReport
    assert.equal(d.status, 'found', JSON.stringify(attrs))
    for (const [k, v] of Object.entries(expected)) assert.equal(d[k], v, `${JSON.stringify(attrs)} -> ${k}`)
  }
  const partial = (await setup({ handler: () => ({ status: 200, json: domainJson('example.com', { last_analysis_stats: { malicious: 2, harmless: 5 } }) }) }).run('https://example.com/')).domainReport
  assert.deepEqual(partial.stats, { malicious: 2, suspicious: null, harmless: 5, undetected: null, timeout: null, other: {} })
})

// ---------- provider errors ----------
test('HTTP errors map to explicit statuses', async () => {
  const err = (status, code) => ({ status, json: { error: { code, message: 'm' } } })
  const table = [
    [err(401, 'WrongCredentialsError'), 'auth_failed', 'wrong_credentials'], [err(403, 'ForbiddenError'), 'auth_failed', 'forbidden'],
    [err(429, 'QuotaExceededError'), 'quota_exceeded', 'quota_exceeded'], [err(429, 'TooManyRequestsError'), 'rate_limited', 'too_many_requests'],
    [err(429, undefined), 'rate_limited', 'too_many_requests'], [err(500, 'TransientError'), 'unavailable', 'provider_error'],
    [{ status: 503, json: null }, 'unavailable', 'provider_error'], [err(400, 'BadRequestError'), 'error', 'bad_request'], [err(418, 'Teapot'), 'error', 'unexpected_response'],
  ]
  for (const [response, status, reason] of table) {
    const r = await setup({ handler: () => response }).run('https://example.com/a')
    assert.equal(r.domainReport.status, status, `${response.status} ${response.json?.error?.code}`)
    assert.equal(r.domainReport.reason, reason)
    assert.equal(r.domainReport.stats, null)
    assert.equal(r.domainReport.detections, null)
    assert.ok(THREAT_STATUSES.includes(r.status))
    assert.equal(r.status, status === 'error' ? 'error' : status)
    assert.equal(r.reason, reason)
  }
})

test('transport failures: timeout, network, oversize, redirect', async () => {
  const cases = [['timeout', 'timeout', 'timeout'], ['network_error', 'unavailable', 'network_error'], ['response_too_large', 'unavailable', 'response_too_large'], ['unexpected_redirect', 'unavailable', 'unexpected_redirect']]
  for (const [kind, status, reason] of cases) {
    const r = await setup({ handler: () => { throw new VtTransportError(kind) } }).run('https://example.com/a')
    assert.equal(r.status, status, kind)
    assert.equal(r.domainReport.reason, reason, kind)
    assert.equal(r.urlReport.status, status === 'timeout' ? 'timeout' : 'unavailable')
  }
})

test('malformed or unexpected 200 responses are never trusted', async () => {
  const bad = [null, 'text', [], 42, {}, { data: null }, { data: 'x' }, { data: { type: 'file', id: 'example.com', attributes: {} } }, { data: { type: 'domain', id: 'other.com', attributes: domainAttrs() } },
    { data: { type: 'domain', id: 'example.com' } }, { data: { type: 'domain', id: 'example.com', attributes: [] } }, { data: { type: 'domain', attributes: {} } }]
  for (const json of bad) {
    const r = await setup({ handler: (req, kind) => ({ status: 200, json: kind === 'domain' ? json : null }) }).run('https://example.com/')
    assert.equal(r.domainReport.status, 'malformed_response', JSON.stringify(json))
    assert.equal(r.domainReport.stats, null)
    assert.equal(r.urlReport.status, 'malformed_response')
    assert.equal(r.status, 'unavailable')
  }
})

test('unexpected exceptions are contained and never leak the key or the message', async () => {
  const logged = []
  const original = console.error
  console.error = (...a) => logged.push(a.join(' '))
  try {
    const r = await setup({ handler: () => { throw new Error(`boom with ${KEY}`) } }).run('https://example.com/a')
    assert.equal(r.status, 'error')
    assert.equal(r.domainReport.reason, 'internal_error')
    assert.ok(!JSON.stringify(r).includes(KEY) && !JSON.stringify(r).includes('boom'))
    assert.ok(!logged.join('\n').includes(KEY))
    const syncThrow = await createThreatIntel({ apiKey: KEY, transport: () => { throw new Error(KEY) } }).lookup(target('https://example.com/'))
    assert.equal(syncThrow.status, 'error')
    assert.ok(!JSON.stringify(syncThrow).includes(KEY))
    const bad = await createThreatIntel({ apiKey: KEY, transport: async () => ({}) }).lookup({ url: 'not a URL object', hostname: 'example.com', ipVersion: 0 })
    assert.equal(bad.status, 'error')
  } finally { console.error = original }
})

// ---------- back-off, local budget ----------
test('provider rate limit / quota / auth failures back off without retries', async () => {
  for (const [response, status, waitMs] of [
    [{ status: 429, json: { error: { code: 'QuotaExceededError' } } }, 'quota_exceeded', 600_000],
    [{ status: 429, json: { error: { code: 'TooManyRequestsError' } } }, 'rate_limited', 60_000],
    [{ status: 401, json: { error: { code: 'WrongCredentialsError' } } }, 'auth_failed', 300_000],
  ]) {
    const ctx = setup({ handler: () => response })
    await ctx.run('https://example.com/a')
    const used = ctx.calls.length
    assert.ok(used >= 1 && used <= 2)
    const again = await ctx.run('https://other-site.org/b')
    assert.equal(ctx.calls.length, used, 'no request while backing off')
    assert.equal(again.status, status)
    assert.equal(again.domainReport.reason, 'provider_backoff')
    ctx.advance(waitMs + 1000)
    ctx.handler = (req, kind) => ({ status: 200, json: kind === 'domain' ? domainJson('other-site.org', domainAttrs()) : urlJson(urlAttrs()) })
    assert.equal((await ctx.run('https://other-site.org/b')).status, 'report_found')
  }
  const ra = setup({ handler: () => ({ status: 429, json: { error: { code: 'TooManyRequestsError' } }, retryAfterSeconds: 5 }) })
  await ra.run('https://example.com/a')
  ra.advance(6000)
  ra.handler = () => notFound
  assert.equal((await ra.run('https://example.com/zzz')).status, 'no_report') // Retry-After was honoured, not the 60s default
})

test('client-side budget keeps the server inside the provider limits (per minute and per UTC day)', async () => {
  const perMinute = setup({ maxPerMinute: 3 })
  const first = await perMinute.run('https://a-site.com/p') // 2 requests
  const second = await perMinute.run('https://b-site.com/p') // 1 allowed, 1 refused
  assert.equal(first.status, 'report_found')
  assert.equal(perMinute.calls.length, 3)
  assert.deepEqual([second.domainReport.status, second.urlReport.status].sort(), ['found', 'rate_limited'])
  const third = await perMinute.run('https://c-site.com/p')
  assert.equal(third.status, 'rate_limited')
  assert.equal(third.domainReport.reason, 'local_rate_limit')
  assert.equal(perMinute.calls.length, 3)
  perMinute.advance(61_000)
  assert.equal((await perMinute.run('https://c-site.com/p')).status, 'report_found')

  const perDay = setup({ maxPerMinute: 100, maxPerDay: 2, now: '2026-10-02T23:00:00Z' })
  await perDay.run('https://a-site.com/p')
  assert.equal((await perDay.run('https://b-site.com/p')).status, 'rate_limited')
  perDay.advance(2 * 3_600_000) // past 00:00 UTC
  assert.equal((await perDay.run('https://b-site.com/p')).status, 'report_found')
})

// ---------- cache ----------
test('cache: hits cost no request and disclose nothing; documented TTLs apply', async () => {
  const ctx = setup()
  const a = await ctx.run('https://example.com/a')
  assert.equal(ctx.calls.length, 2)
  assert.deepEqual(a.disclosure.sharedWithProvider.sort(), ['example.com', 'https://example.com/a'])
  const b = await ctx.run('https://example.com/a')
  assert.equal(ctx.calls.length, 2)
  assert.equal(b.domainReport.fromCache, true)
  assert.equal(b.urlReport.fromCache, true)
  assert.equal(b.domainReport.retrievedAt, a.domainReport.retrievedAt)
  assert.deepEqual(b.disclosure.sharedWithProvider, [])
  ctx.advance(6 * 3_600_000 - 1000)
  await ctx.run('https://example.com/a')
  assert.equal(ctx.calls.length, 2) // still inside the 6 hour TTL
  ctx.advance(2000)
  const c = await ctx.run('https://example.com/a')
  assert.equal(ctx.calls.length, 4)
  assert.equal(c.domainReport.fromCache, false)
})

test('cache: "no report" is remembered for only 15 minutes; failures are never cached', async () => {
  const ctx = setup({ handler: () => notFound })
  await ctx.run('https://example.com/a')
  ctx.advance(14 * 60_000)
  await ctx.run('https://example.com/a')
  assert.equal(ctx.calls.length, 2)
  ctx.advance(2 * 60_000)
  await ctx.run('https://example.com/a')
  assert.equal(ctx.calls.length, 4)

  const flaky = setup({ handler: () => ({ status: 500, json: null }) })
  await flaky.run('https://example.com/a')
  flaky.handler = (req, kind) => ({ status: 200, json: kind === 'domain' ? domainJson('example.com', domainAttrs()) : urlJson(urlAttrs()) })
  assert.equal((await flaky.run('https://example.com/a')).status, 'report_found')
})

test('cache is bounded and evicts the oldest entries', async () => {
  const ctx = setup({ maxCacheEntries: 3, maxPerMinute: 1000 })
  const sites = ['aa.com', 'bb.com', 'cc.com', 'dd.com', 'ee.com']
  for (const s of sites) await ctx.run(`https://${s}/?q=1`) // query string: only the domain is looked up
  assert.equal(ctx.calls.length, 5)
  await ctx.run('https://ee.com/?q=1')
  await ctx.run('https://dd.com/?q=1')
  await ctx.run('https://cc.com/?q=1')
  assert.equal(ctx.calls.length, 5) // the three newest are cached
  await ctx.run('https://aa.com/?q=1')
  assert.equal(ctx.calls.length, 6) // the oldest was evicted
})

test('identical simultaneous lookups share one request', async () => {
  let release
  const gate = new Promise((r) => { release = r })
  const ctx = setup({ handler: async (req, kind) => { await gate; return { status: 200, json: kind === 'domain' ? domainJson('example.com', domainAttrs()) : urlJson(urlAttrs()) } } })
  const both = Promise.all([ctx.run('https://example.com/a'), ctx.run('https://example.com/a')])
  await new Promise((r) => setImmediate(r))
  release()
  const [x, y] = await both
  assert.equal(ctx.calls.length, 2)
  assert.equal(x.status, 'report_found')
  assert.equal(y.status, 'report_found')
})

// ---------- what is (not) sent ----------
test('URLs that may hold secrets are not sent: credentials and query strings', async () => {
  const cred = setup()
  const c = await cred.run('https://user:hunter2@example.com/a')
  assert.equal(c.urlReport.status, 'skipped')
  assert.equal(c.urlReport.reason, 'contains_credentials')
  assert.equal(c.urlReport.queried, null)
  assert.deepEqual(paths(cred), ['/api/v3/domains/example.com'])
  assert.ok(!JSON.stringify(c).includes('hunter2'))
  assert.equal(c.status, 'report_found') // the domain report still stands

  const query = setup()
  const q = await query.run('https://example.com/reset?token=SECRET123')
  assert.equal(q.urlReport.reason, 'contains_query_string')
  assert.ok(!JSON.stringify(q).includes('SECRET123'))
  assert.ok(!query.calls.some((x) => Buffer.from(x.path.split('/').pop(), 'base64url').toString().includes('SECRET123')))
  assert.match(q.urlReport.explanation, /not sent to VirusTotal/)

  const optIn = setup({ allowUrlQuery: true })
  await optIn.run('https://example.com/reset?token=abc')
  assert.ok(optIn.calls.some((x) => Buffer.from(x.path.split('/').pop(), 'base64url').toString() === 'https://example.com/reset?token=abc'))

  const frag = setup()
  const f = await frag.run('https://example.com/page#section-2')
  assert.equal(f.urlReport.queried, 'https://example.com/page')
  assert.ok(!frag.calls.some((x) => x.path.includes(b64('#section-2'))))
})

test('IP hosts, shared hosting and odd hosts: the domain lookup is unsupported, never guessed', async () => {
  const ip = setup()
  const a = await ip.run('http://8.8.8.8/x')
  assert.equal(a.domainReport.status, 'unsupported')
  assert.equal(a.domainReport.reason, 'ip_host')
  assert.equal(a.urlReport.status, 'found')
  assert.deepEqual(paths(ip), [`/api/v3/urls/${b64('http://8.8.8.8/x')}`])

  const v6 = await setup().run('http://[2001:4860:4860::8888]/')
  assert.equal(v6.domainReport.reason, 'ip_host')

  const shared = setup()
  const s = await shared.run('https://someone.github.io/x')
  assert.equal(s.domainReport.reason, 'shared_hosting_suffix')
  assert.equal(shared.calls.filter((c) => c.path.startsWith('/api/v3/domains/')).length, 0)

  const odd = await setup().run('https://example.invalidtld/')
  assert.equal(odd.domainReport.reason, 'invalid_domain')

  const both = await setup().run('https://user:pw@8.8.8.8/x')
  assert.equal(both.status, 'unsupported')
  assert.equal(both.domainReport.status, 'unsupported')
  assert.equal(both.urlReport.status, 'skipped')

  const idn = setup()
  await idn.run('https://XN--PPLE-43D.com/')
  assert.ok(paths(idn).includes('/api/v3/domains/xn--pple-43d.com'))
})

test('disclosure lists exactly what was sent, says so plainly, and no scan is ever requested', async () => {
  const ctx = setup()
  const r = await ctx.run('https://www.example.com/page')
  assert.deepEqual(r.disclosure.sharedWithProvider.sort(), ['example.com', 'https://www.example.com/page'])
  assert.equal(r.disclosure.scanRequested, false)
  assert.match(r.disclosure.note, /tells VirusTotal about it/)
  assert.match(r.disclosure.note, /may be scanned and added to its public dataset/)
  assert.match(r.disclosure.note, /never submits or requests a scan/)
  const skipped = await setup().run('https://user:pw@8.8.8.8/x')
  assert.deepEqual(skipped.disclosure.sharedWithProvider, [])
})

test('every request is a read-only lookup: no scan, no re-scan, no POST, fixed paths only', async () => {
  const all = []
  for (const href of ['https://example.com/', 'http://8.8.8.8/a', 'https://a.b.example.co.uk/x/y', 'https://example.com/p?x=1', 'https://xn--pple-43d.com/']) {
    const ctx = setup({ allowUrlQuery: href.includes('?') })
    await ctx.run(href)
    all.push(...ctx.calls)
  }
  assert.ok(all.length >= 5)
  for (const call of all) {
    assert.match(call.path, /^\/api\/v3\/(domains\/[a-z0-9.-]+|urls\/[A-Za-z0-9_-]+)$/)
    assert.doesNotMatch(call.path, /analyse|analyze|scan|comments|votes|relationships|\?/)
    assert.deepEqual(Object.keys(call).sort(), ['apiKey', 'path', 'timeoutMs']) // the transport interface has no method, body or host to choose
  }
})

test('nothing from a provider response is ever followed, echoed or used as a destination', async () => {
  const ctx = setup({ handler: (req, kind) => ({ status: 200, json: {
    data: { id: kind === 'domain' ? 'example.com' : 'cd'.repeat(32), type: kind, attributes: { ...(kind === 'domain' ? domainAttrs() : urlAttrs()), last_final_url: 'http://169.254.169.254/evil', title: '<script>x</script>' },
      links: { self: 'http://10.0.0.1/admin', next: 'http://localhost/steal' } },
    links: { self: 'http://127.0.0.1/' },
  } }) })
  const r = await ctx.run('https://example.com/a')
  assert.equal(ctx.calls.length, 2)
  const text = JSON.stringify(r)
  for (const needle of ['169.254', '10.0.0.1', 'localhost', '127.0.0.1', '<script>']) assert.ok(!text.includes(needle), needle)
})

// ---------- key handling and schema ----------
test('the API key is only ever passed to the transport, never returned or logged', async () => {
  const logged = []
  const originals = { log: console.log, error: console.error, warn: console.warn }
  console.log = console.error = console.warn = (...a) => logged.push(a.join(' '))
  const outputs = []
  try {
    const handlers = [undefined, () => notFound, () => ({ status: 401, json: { error: { code: 'WrongCredentialsError', message: `bad key ${KEY}` } } }),
      () => ({ status: 429, json: { error: { code: 'QuotaExceededError', message: KEY } } }), () => ({ status: 500, json: { error: { message: KEY } } }),
      () => { throw new VtTransportError('timeout') }, () => ({ status: 200, json: { data: { type: 'domain', id: KEY, attributes: {} } } })]
    for (const handler of handlers) {
      const ctx = setup({ handler })
      outputs.push(await ctx.run('https://example.com/a'))
      assert.ok(ctx.calls.every((c) => c.apiKey === KEY))
    }
    outputs.push(await setup({ apiKey: '' }).run('https://example.com/a'))
  } finally { Object.assign(console, originals) }
  assert.ok(!JSON.stringify(outputs).includes(KEY))
  assert.ok(!logged.join('\n').includes(KEY))
})

test('every result has the same shape and only documented statuses', async () => {
  const results = [
    await setup().run('https://example.com/a'), await setup({ handler: () => notFound }).run('https://example.com/a'), await setup({ apiKey: '' }).run('https://example.com/a'),
    await setup({ enabled: false }).run('https://example.com/a'), await setup().run('https://user:pw@8.8.8.8/x'),
    await setup({ handler: () => ({ status: 429, json: { error: { code: 'QuotaExceededError' } } }) }).run('https://example.com/a'),
  ]
  const keys = Object.keys(results[0]).sort()
  const reportKeys = Object.keys(results[0].domainReport).sort()
  for (const r of results) {
    assert.deepEqual(Object.keys(r).sort(), keys)
    assert.ok(THREAT_STATUSES.includes(r.status), r.status)
    assert.ok(r.explanation.length > 20)
    for (const rep of [r.domainReport, r.urlReport].filter(Boolean)) {
      assert.deepEqual(Object.keys(rep).sort(), reportKeys)
      assert.ok(REPORT_STATUSES.includes(rep.status), rep.status)
      assert.ok(rep.explanation.length > 20)
    }
    assert.equal(r.provider.website, 'https://www.virustotal.com')
    assert.equal(typeof r.checkedAt, 'string')
  }
})

// ---------- transport (stubbed https.request) ----------
function fakeVt(respond) {
  const seen = []
  const request = (opts, cb) => {
    seen.push(opts)
    const req = new EventEmitter()
    req.destroy = () => { req.destroyed = true }
    req.end = () => respond(req, cb)
    return req
  }
  return { request, seen }
}
function sendJson(cb, status, body, headers = {}) {
  const res = new EventEmitter()
  res.statusCode = status
  res.headers = headers
  res.resume = () => {}
  cb(res)
  queueMicrotask(() => { if (body !== undefined) res.emit('data', Buffer.from(typeof body === 'string' ? body : JSON.stringify(body))); res.emit('end') })
}

test('transport: fixed host, GET only, key in a header, safe DNS lookup', async () => {
  const lookup = () => {}
  const { request, seen } = fakeVt((req, cb) => sendJson(cb, 200, { ok: 1 }))
  const get = createVtTransport({ request, lookup })
  const r = await get({ path: '/api/v3/domains/example.com', apiKey: KEY })
  assert.deepEqual(r, { status: 200, json: { ok: 1 }, retryAfterSeconds: undefined })
  const o = seen[0]
  assert.equal(o.hostname, VT_HOST)
  assert.equal(o.hostname, 'www.virustotal.com')
  assert.equal(o.port, 443)
  assert.equal(o.protocol, 'https:')
  assert.equal(o.method, 'GET')
  assert.equal(o.path, '/api/v3/domains/example.com')
  assert.equal(o.headers['x-apikey'], KEY)
  assert.equal(o.lookup, lookup)
  assert.ok(!o.path.includes(KEY))
  assert.equal(typeof createVtTransport().length, 'number')
})

test('transport: error bodies are still read, Retry-After is parsed, non-JSON becomes null', async () => {
  const run = (status, body, headers) => createVtTransport({ request: fakeVt((req, cb) => sendJson(cb, status, body, headers)).request })({ path: '/api/v3/urls/x', apiKey: KEY })
  assert.deepEqual(await run(404, { error: { code: 'NotFoundError' } }), { status: 404, json: { error: { code: 'NotFoundError' } }, retryAfterSeconds: undefined })
  assert.equal((await run(429, { error: { code: 'TooManyRequestsError' } }, { 'retry-after': '30' })).retryAfterSeconds, 30)
  assert.equal((await run(200, '<html>nope</html>')).json, null)
  assert.equal((await run(502, undefined)).json, null)
})

test('transport: redirects, oversize bodies, timeouts and socket errors fail safely without leaking the key', async () => {
  const fails = []
  const attempt = async (respond, opts = {}, call = {}) => {
    const { request, seen } = fakeVt(respond)
    try { await createVtTransport({ request, ...opts })({ path: '/api/v3/domains/example.com', apiKey: KEY, ...call }); return { seen } } catch (err) { fails.push(err); return { err, seen } }
  }
  const redirect = await attempt((req, cb) => sendJson(cb, 301, '', { location: 'https://evil.example/' }))
  assert.equal(redirect.err.kind, 'unexpected_redirect')
  assert.equal(redirect.seen.length, 1) // never followed
  const big = await attempt((req, cb) => sendJson(cb, 200, 'x'.repeat(5000)), { maxBytes: 100 })
  assert.equal(big.err.kind, 'response_too_large')
  const slow = await attempt(() => {}, {}, { timeoutMs: 20 })
  assert.equal(slow.err.kind, 'timeout')
  const socket = await attempt((req) => req.emit('error', new Error(`ECONNRESET ${KEY}`)))
  assert.equal(socket.err.kind, 'network_error')
  const sync = await attempt(() => {}, { request: () => { throw new Error(KEY) } })
  assert.equal(sync.err.kind, 'network_error')
  for (const e of fails) {
    assert.ok(e instanceof VtTransportError)
    assert.ok(!e.message.includes(KEY) && !String(e.stack).includes(KEY))
  }
})

// ---------- through the real API ----------
test('API with the real threat service: separate field, honest coverage, key never in the response', async () => {
  const ctx = setup()
  ctx.handler = (req, kind) => (kind === 'domain' ? { status: 200, json: domainJson('example.com', domainAttrs(BAD)) } : notFound)
  const domain = { lookup: async () => ({ status: 'unavailable', reason: 'timeout', registrableDomain: 'example.com', creationDate: null, ageDays: null, recentlyRegistered: null, registry: null, checkedAt: 'x', explanation: 'e' }) }
  const tlsStub = { inspect: async () => ({ status: 'skipped', reason: 'disabled', hostname: 'example.com', port: 443, connectionAttempted: false, connectionEstablished: null, chainVerified: null, hostnameMatches: null, protocol: null, certificate: null, checkedAt: 'x', explanation: 'e' }) }
  const app = createApp({ domainIntel: domain, tlsIntel: tlsStub, threatIntel: ctx.intel }).listen(0, '127.0.0.1')
  await new Promise((r) => app.once('listening', r))
  const res = await fetch(`http://127.0.0.1:${app.address().port}/api/analyze`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: 'https://www.example.com/p?session=SECRET' }),
  })
  const text = await res.text()
  app.close()
  const data = JSON.parse(text).data
  assert.equal(res.status, 200)
  assert.ok(!text.includes(KEY))
  // submittedUrl echoes the caller's own input (existing behaviour); the provider section and the provider requests must not carry the query string
  assert.ok(!JSON.stringify(data.threatIntelligence).includes('SECRET'))
  assert.ok(!ctx.calls.some((c) => Buffer.from(c.path.split('/').pop(), 'base64url').toString().includes('SECRET')))
  assert.equal(data.threatIntelligence.status, 'report_found')
  assert.equal(data.threatIntelligence.domainReport.detections, 'reported')
  assert.equal(data.threatIntelligence.urlReport.reason, 'contains_query_string')
  assert.equal(data.websiteContacted, false) // VirusTotal lookups are not contact with the submitted site
  assert.equal(data.pageContentFetched, false)
  assert.equal(data.coverage.performed.find((c) => c.id === 'threat_intelligence').outcome, 'report_found')
  assert.equal(data.coverage.notPerformed.some((c) => c.id === 'threat_intelligence'), false)
  assert.deepEqual(data.indicators.map((i) => i.id).filter((id) => /threat|virus|malicious/i.test(id)), []) // no indicator created from detections
  assert.equal('score' in data || 'verdict' in data, false)
  assert.ok(ctx.calls.every((c) => c.path.startsWith('/api/v3/domains/') || c.path.startsWith('/api/v3/urls/')))
})
