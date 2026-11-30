import { test } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { PassThrough } from 'node:stream'
import { createDomainIntel, parseCreationDate, calculateAgeDays, IANA_BOOTSTRAP_URL } from '../src/domain/domainIntel.js'
import { RdapError, createHttpGetJson, createSafeLookup } from '../src/domain/rdapClient.js'
import { splitHostname } from '../src/analysis/hostname.js'

// No test here touches the network: every registry response is a stub.
const BOOTSTRAP = {
  services: [
    [['com', 'net'], ['https://rdap.verisign.com/com/v1/']],
    [['uk'], ['http://insecure.example/', 'https://rdap.nominet.uk/uk/']],
    [['org'], ['http://rdap.org/', 'https://127.0.0.1/', 'https://user:pw@rdap.example/', 'https://rdap.example:8443/']],
  ],
}
const domainResp = (ldhName, events) => ({ objectClassName: 'domain', ldhName, ...(events !== undefined && { events }) })
const registered = (iso) => [{ eventAction: 'registration', eventDate: iso }, { eventAction: 'last changed', eventDate: '2025-01-01T00:00:00Z' }]
const fail = (kind, opts) => () => { throw new RdapError(kind, opts) }

function setup({ rdap = () => domainResp('example.com', registered('2026-09-22T00:00:00Z')), bootstrap = BOOTSTRAP, nowIso = '2026-10-02T12:00:00Z' } = {}) {
  const calls = []
  const ctx = { rdap, bootstrap, clock: new Date(nowIso), calls }
  const getJson = async (url) => {
    calls.push(url)
    if (url === IANA_BOOTSTRAP_URL) return typeof ctx.bootstrap === 'function' ? ctx.bootstrap() : ctx.bootstrap
    return ctx.rdap(url)
  }
  ctx.intel = createDomainIntel({ getJson, now: () => new Date(ctx.clock) })
  ctx.rdapCalls = () => calls.filter((u) => u !== IANA_BOOTSTRAP_URL)
  return ctx
}

// ---------- successful lookup ----------
test('successful lookup returns date, age and the registrable domain (not the subdomain)', async () => {
  const t = setup({ rdap: () => domainResp('example.com', registered('1995-08-14T04:00:00Z')) })
  const r = await t.intel.lookup('www.login.example.com')
  assert.equal(r.status, 'available')
  assert.equal(r.registrableDomain, 'example.com')
  assert.equal(r.creationDate, '1995-08-14T04:00:00.000Z')
  assert.equal(r.ageDays, 11372)
  assert.equal(r.recentlyRegistered, false)
  assert.equal(r.registry, 'rdap.verisign.com')
  assert.equal(r.reason, null)
  assert.match(r.explanation, /does not show who runs the site/)
  assert.deepEqual(t.rdapCalls(), ['https://rdap.verisign.com/com/v1/domain/example.com'])
  assert.equal('score' in r || 'verdict' in r || 'safe' in r, false)
})

test('recent registration is flagged for wording only, with a caution against over-reading it', async () => {
  const t = setup() // registered 2026-09-22, "now" 2026-10-02
  const r = await t.intel.lookup('example.com')
  assert.equal(r.ageDays, 10)
  assert.equal(r.recentlyRegistered, true)
  assert.match(r.explanation, /age alone proves nothing/)
})

test('multi-part suffixes use the PSL and the right registry', async () => {
  const t = setup({ rdap: () => domainResp('example.co.uk', registered('2010-01-01T00:00:00Z')) })
  const r = await t.intel.lookup('shop.example.co.uk')
  assert.equal(r.registrableDomain, 'example.co.uk')
  assert.deepEqual(t.rdapCalls(), ['https://rdap.nominet.uk/uk/domain/example.co.uk']) // the plain-http entry was ignored
  assert.equal(splitHostname('shop.example.co.uk').registrableDomain, 'example.co.uk')
  assert.equal(splitHostname('a.b.example.com.au').registrableDomain, 'example.com.au')
})

test('earliest valid registration event wins', async () => {
  const events = [{ eventAction: 'registration', eventDate: 'garbage' }, { eventAction: 'Registration', eventDate: '2020-05-05T00:00:00Z' }, { eventAction: 'registration', eventDate: '2019-04-04T00:00:00Z' }]
  const r = await setup({ rdap: () => domainResp('example.com', events) }).intel.lookup('example.com')
  assert.equal(r.creationDate, '2019-04-04T00:00:00.000Z')
})

// ---------- missing / unusable creation date ----------
test('successful lookup without a creation date is explicit, not guessed', async () => {
  for (const events of [undefined, [], [{ eventAction: 'last changed', eventDate: '2020-01-01T00:00:00Z' }]]) {
    const r = await setup({ rdap: () => domainResp('example.com', events) }).intel.lookup('example.com')
    assert.equal(r.status, 'no_creation_date')
    assert.equal(r.reason, 'no_creation_date')
    assert.equal(r.creationDate, null)
    assert.equal(r.ageDays, null)
    assert.equal(r.recentlyRegistered, null)
    assert.match(r.explanation, /age is unknown/)
  }
})

test('unusable dates are treated as unknown', async () => {
  for (const eventDate of ['garbage', '2099-01-01T00:00:00Z', '1900-01-01T00:00:00Z', undefined, 12345, '']) {
    const r = await setup({ rdap: () => domainResp('example.com', [{ eventAction: 'registration', eventDate }]) }).intel.lookup('example.com')
    assert.equal(r.status, 'no_creation_date', String(eventDate))
    assert.equal(r.reason, 'invalid_creation_date')
    assert.equal(r.ageDays, null)
  }
})

test('registry says the domain is not found', async () => {
  const r = await setup({ rdap: fail('not_found') }).intel.lookup('unregistered-example.com')
  assert.equal(r.status, 'not_found')
  assert.equal(r.creationDate, null)
  assert.equal(r.ageDays, null)
})

// ---------- invalid / unsupported ----------
test('unsupported inputs never reach the network', async () => {
  const cases = [
    ['8.8.8.8', 'ip_host', null], ['2001:4860:4860::8888', 'ip_host', null],
    ['co.uk', 'invalid_domain', null], ['com', 'invalid_domain', null], ['example.invalidtld', 'invalid_domain', null],
    ['user.github.io', 'shared_hosting_suffix', 'user.github.io'],
  ]
  for (const [host, reason, domain] of cases) {
    const t = setup()
    const r = await t.intel.lookup(host)
    assert.equal(r.status, 'unsupported', host)
    assert.equal(r.reason, reason, host)
    assert.equal(r.registrableDomain, domain, host)
    assert.equal(t.calls.length, 0, `${host} must not trigger any request`)
    assert.equal(r.ageDays, null)
  }
})

test('TLD without a usable RDAP server is unsupported; untrusted bootstrap entries are ignored', async () => {
  for (const host of ['example.museum', 'example.org']) { // museum: absent; org: only http/IP/credential/port entries
    const t = setup()
    const r = await t.intel.lookup(host)
    assert.equal(r.status, 'unsupported', host)
    assert.equal(r.reason, 'no_rdap_server', host)
    assert.equal(t.rdapCalls().length, 0, host)
  }
})

test('the queried URL is built only from the validated registrable domain and the registry base', async () => {
  for (const host of ['example.com/../../etc/passwd', 'user:pw@example.com', 'EXAMPLE.com']) {
    const t = setup({ rdap: () => domainResp('example.com', registered('2020-01-01T00:00:00Z')) })
    await t.intel.lookup(host)
    assert.deepEqual(t.rdapCalls(), ['https://rdap.verisign.com/com/v1/domain/example.com'], host)
  }
  const t = setup()
  assert.equal((await t.intel.lookup('exa%mple.com')).status, 'unsupported')
  assert.equal(t.rdapCalls().length, 0)
})

// ---------- failures ----------
test('timeouts and network failures are "unavailable", not a result about the domain', async () => {
  for (const kind of ['timeout', 'network_error', 'server_error', 'unexpected_redirect', 'response_too_large']) {
    const r = await setup({ rdap: fail(kind) }).intel.lookup('example.com')
    assert.equal(r.status, 'unavailable', kind)
    assert.equal(r.reason, kind)
    assert.equal(r.creationDate, null)
    assert.equal(r.ageDays, null)
    assert.match(r.explanation, /could not be completed|took too long/)
  }
})

test('unexpected errors are contained and never leak details', async () => {
  const original = console.error
  console.error = () => {}
  try {
    const r = await setup({ rdap: () => { throw new TypeError('secret internal detail') } }).intel.lookup('example.com')
    assert.equal(r.status, 'unavailable')
    assert.equal(r.reason, 'internal_error')
    assert.ok(!JSON.stringify(r).includes('secret'))
  } finally { console.error = original }
})

test('rate limiting: reported, and the registry is left alone until the backoff passes', async () => {
  const t = setup({ rdap: fail('rate_limited', { retryAfterSeconds: 30 }) })
  const first = await t.intel.lookup('example.com')
  assert.equal(first.status, 'rate_limited')
  assert.equal(first.reason, 'rate_limited')
  assert.equal(first.ageDays, null)
  const second = await t.intel.lookup('other.com') // same registry
  assert.equal(second.status, 'rate_limited')
  assert.equal(t.rdapCalls().length, 1)
  t.clock = new Date(t.clock.getTime() + 31_000)
  t.rdap = () => domainResp('other.com', registered('2020-01-01T00:00:00Z'))
  assert.equal((await t.intel.lookup('other.com')).status, 'available')
  assert.equal(t.rdapCalls().length, 2)
})

test('malformed RDAP responses', async () => {
  const bad = ['text', [], null, 42, { objectClassName: 'entity' }, domainResp('different.com', []), { objectClassName: 'domain', ldhName: 'example.com', events: 'nope' }]
  for (const body of bad) {
    const r = await setup({ rdap: () => body }).intel.lookup('example.com')
    assert.equal(r.status, 'unavailable', JSON.stringify(body))
    assert.equal(r.reason, 'malformed_response')
    assert.equal(r.creationDate, null)
  }
  assert.equal((await setup({ rdap: fail('malformed_response') }).intel.lookup('example.com')).reason, 'malformed_response')
})

test('bootstrap problems: malformed list, failure and short negative caching', async () => {
  for (const bootstrap of [{}, { services: 'x' }, { services: [] }, 'text', null]) {
    const r = await setup({ bootstrap }).intel.lookup('example.com')
    assert.equal(r.status, 'unavailable')
    assert.equal(r.reason, 'bootstrap_unavailable')
  }
  const t = setup({ bootstrap: () => { throw new RdapError('timeout') } })
  assert.equal((await t.intel.lookup('example.com')).reason, 'bootstrap_unavailable')
  await t.intel.lookup('example.net')
  assert.equal(t.calls.length, 1) // not hammered while the failure is fresh
  t.clock = new Date(t.clock.getTime() + 61_000)
  t.bootstrap = BOOTSTRAP
  assert.equal((await t.intel.lookup('example.com')).status, 'available')
})

test('the bootstrap list is fetched once and results are cached', async () => {
  const t = setup({ nowIso: '2026-10-02T23:50:00Z', rdap: () => domainResp('example.com', registered('2026-09-22T00:00:00Z')) })
  const a = await t.intel.lookup('example.com')
  await t.intel.lookup('example.net').catch(() => {})
  assert.equal(t.calls.filter((u) => u === IANA_BOOTSTRAP_URL).length, 1)
  t.clock = new Date('2026-10-03T00:10:00Z') // UTC day rolls over while the entry is still cached
  const b = await t.intel.lookup('example.com')
  assert.equal(t.rdapCalls().filter((u) => u.endsWith('example.com')).length, 1)
  assert.equal(b.ageDays, a.ageDays + 1)
})

// ---------- dates and age ----------
test('creation dates are parsed as UTC', () => {
  const now = new Date('2026-10-02T00:00:00Z')
  assert.equal(parseCreationDate('2024-03-10T23:30:00-05:00', now).toISOString(), '2024-03-11T04:30:00.000Z')
  assert.equal(parseCreationDate('2024-03-10T12:00:00', now).toISOString(), '2024-03-10T12:00:00.000Z') // no zone: UTC, not local
  assert.equal(parseCreationDate('2024-03-10', now).toISOString(), '2024-03-10T00:00:00.000Z')
  for (const bad of ['', 'yesterday', '2024-13-45', '2099-01-01T00:00:00Z', '1984-12-31T00:00:00Z', null, undefined, 5, {}])
    assert.equal(parseCreationDate(bad, now), null, String(bad))
})

test('age is whole UTC calendar days', () => {
  const days = (c, n) => calculateAgeDays(new Date(c), new Date(n))
  assert.equal(days('2024-01-01T00:00:00Z', '2024-01-01T23:59:59Z'), 0)
  assert.equal(days('2024-01-01T23:59:59Z', '2024-01-02T00:00:01Z'), 1) // crosses a UTC midnight
  assert.equal(days('2024-02-28T10:00:00Z', '2024-03-01T10:00:00Z'), 2) // leap year
  assert.equal(days('2023-02-28T10:00:00Z', '2023-03-01T10:00:00Z'), 1)
  assert.equal(days('2024-03-10T23:30:00-05:00', '2024-03-12T01:00:00Z'), 1) // 04:30Z on the 11th
  assert.equal(days('2026-10-03T00:00:00Z', '2026-10-02T12:00:00Z'), 0) // slight clock skew never goes negative
})

// ---------- transport (stubbed https request) ----------
function fakeRequest(respond) {
  const seen = []
  const request = (url, opts, cb) => {
    seen.push({ url: String(url), opts })
    const req = new EventEmitter()
    req.destroy = () => { req.destroyed = true }
    req.end = () => respond(req, cb)
    return req
  }
  return { request, seen }
}
function reply(cb, status, body, headers = {}) {
  const res = new PassThrough()
  res.statusCode = status
  res.headers = headers
  cb(res)
  res.end(body)
}

test('transport: success, and the request is https-only with a safe lookup', async () => {
  const { request, seen } = fakeRequest((req, cb) => reply(cb, 200, '{"ok":1}'))
  const lookup = () => {}
  const getJson = createHttpGetJson({ request, lookup })
  assert.deepEqual(await getJson('https://rdap.example/domain/x.com'), { ok: 1 })
  assert.equal(seen[0].opts.lookup, lookup)
  assert.match(seen[0].opts.headers.Accept, /rdap\+json/)
  await assert.rejects(getJson('http://rdap.example/'), { kind: 'network_error' })
  assert.equal(seen.length, 1) // plain http was refused before any request
})

test('transport: status codes map to error kinds', async () => {
  const run = (status, headers) => createHttpGetJson({ request: fakeRequest((req, cb) => reply(cb, status, '{}', headers)).request })('https://r.example/')
  await assert.rejects(run(429, { 'retry-after': '45' }), (e) => e.kind === 'rate_limited' && e.retryAfterSeconds === 45)
  await assert.rejects(run(429, {}), (e) => e.kind === 'rate_limited' && e.retryAfterSeconds === undefined)
  await assert.rejects(run(404), { kind: 'not_found' })
  await assert.rejects(run(500), { kind: 'server_error' })
  await assert.rejects(run(301, { location: 'https://elsewhere.example/' }), { kind: 'unexpected_redirect' })
})

test('transport: bad JSON, oversize body, timeout and socket errors', async () => {
  const make = (respond, extra) => createHttpGetJson({ request: fakeRequest(respond).request, ...extra })
  await assert.rejects(make((req, cb) => reply(cb, 200, '<html>')) ('https://r.example/'), { kind: 'malformed_response' })

  let destroyed
  await assert.rejects(make((req, cb) => { destroyed = req; reply(cb, 200, 'x'.repeat(2000)) }, { maxBytes: 100 })('https://r.example/'), { kind: 'response_too_large' })
  assert.equal(destroyed.destroyed, true)

  let hung
  await assert.rejects(make((req) => { hung = req })('https://r.example/', { timeoutMs: 20 }), { kind: 'timeout' })
  assert.equal(hung.destroyed, true)

  await assert.rejects(make((req) => req.emit('error', new Error('ECONNRESET')))('https://r.example/'), { kind: 'network_error' })
})

test('safe lookup refuses private and reserved addresses', async () => {
  const run = (addrs, options = {}, err = null) => new Promise((resolve) =>
    createSafeLookup((h, o, cb) => cb(err, addrs))('registry.example', options, (...args) => resolve(args)))
  const pub = [{ address: '93.184.216.34', family: 4 }]
  assert.deepEqual(await run(pub, { all: true }), [null, pub])
  assert.deepEqual(await run(pub), [null, '93.184.216.34', 4])
  for (const addrs of [[{ address: '10.0.0.1', family: 4 }], [{ address: '127.0.0.1', family: 4 }], [{ address: '::1', family: 6 }], [{ address: '169.254.169.254', family: 4 }], [...pub, { address: '192.168.1.5', family: 4 }], []])
    assert.ok((await run(addrs, { all: true }))[0] instanceof Error, JSON.stringify(addrs))
  assert.ok((await run(null, {}, new Error('ENOTFOUND')))[0] instanceof Error)
})
