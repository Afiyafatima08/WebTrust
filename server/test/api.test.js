import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createApp } from '../src/app.js'
import { createDomainIntel } from '../src/domain/domainIntel.js'

// Domain lookups are faked so these tests never depend on live registries.
const intelCalls = []
const defaultIntelReply = (host) => ({
  status: 'available', reason: null, registrableDomain: host, creationDate: '1995-08-14T04:00:00.000Z', ageDays: 11372,
  recentlyRegistered: false, registry: 'rdap.test', checkedAt: '2026-10-02T00:00:00.000Z', explanation: 'test',
})
let intelReply = defaultIntelReply
const fakeIntel = { lookup: async (host) => { intelCalls.push(host); return intelReply(host) } }

// Same for the TLS check: no test here opens a real connection.
const tlsCalls = []
const tlsResult = (status, over = {}) => ({
  status, reason: null, hostname: 'example.com', port: 443, connectionAttempted: false, connectionEstablished: null, chainVerified: null,
  hostnameMatches: null, protocol: null, certificate: null, checkedAt: '2026-10-02T00:00:00.000Z', explanation: 'test', ...over,
})
let tlsReply = () => tlsResult('skipped', { reason: 'disabled' })
const fakeTls = { inspect: async (host) => { tlsCalls.push(host); return tlsReply(host) } }

// And for threat intelligence: no test here calls VirusTotal or touches a real API key.
const threatCalls = []
const threatResult = (status, over = {}) => ({
  status, reason: null, provider: { name: 'VirusTotal', apiVersion: 'v3', website: 'https://www.virustotal.com' }, domainReport: null, urlReport: null,
  disclosure: { sharedWithProvider: [], scanRequested: false, note: 'n' }, checkedAt: '2026-10-02T00:00:00.000Z', explanation: 'test', ...over,
})
let threatReply = () => threatResult('not_configured', { reason: 'missing_api_key' })
const fakeThreat = { lookup: async (arg) => { threatCalls.push(arg); return threatReply(arg) } }

let server, base
before(async () => {
  server = createApp({ rateLimit: { max: 1000, windowMs: 60_000 }, domainIntel: fakeIntel, tlsIntel: fakeTls, threatIntel: fakeThreat }).listen(0, '127.0.0.1')
  await new Promise((r) => server.once('listening', r))
  base = `http://127.0.0.1:${server.address().port}`
})
after(() => server.close())

const post = (body, headers = { 'Content-Type': 'application/json' }) =>
  fetch(`${base}/api/analyze`, { method: 'POST', headers, body: typeof body === 'string' ? body : JSON.stringify(body) })
const analyze = async (url) => ({ res: await post({ url }), })
const ids = (data) => data.indicators.map((i) => i.id)
async function ok(url) {
  const res = await post({ url })
  assert.equal(res.status, 200, `${url} should be accepted`)
  return (await res.json()).data
}
async function rejected(url, status, code) {
  const res = await post({ url })
  const json = await res.json()
  assert.equal(res.status, status, url)
  assert.equal(json.ok, false)
  assert.equal(json.error.code, code, url)
  assert.ok(json.error.message)
}

test('health endpoint', async () => {
  const res = await fetch(`${base}/api/health`)
  assert.deepEqual(await res.json(), { ok: true })
})

test('ordinary URL: facts, no score, honest coverage', async () => {
  const data = await ok('https://example.com')
  assert.equal(data.normalizedUrl, 'https://example.com/')
  assert.equal(data.websiteContacted, false)
  assert.equal('score' in data, false)
  assert.deepEqual(data.indicators, [])
  assert.ok(data.observations.find((o) => o.id === 'registrable_domain' && o.value === 'example.com'))
  assert.deepEqual(data.coverage.performed.map((c) => c.id), ['url_structure', 'domain'])
  assert.equal(data.coverage.performed[1].outcome, 'available')
  assert.equal(data.coverage.notPerformed.some((c) => c.id === 'domain'), false)
  for (const id of ['reputation', 'website_signals']) {
    assert.ok(data.coverage.notPerformed.find((c) => c.id === id && c.status === 'not_implemented'))
  }
})

test('domain intelligence is a separate field; URL-structure fields are unchanged', async () => {
  const data = await ok('https://www.example.com/path')
  assert.equal(data.domainIntelligence.status, 'available')
  for (const key of ['submittedUrl', 'normalizedUrl', 'analyzedAt', 'websiteContacted', 'observations', 'indicators', 'summary', 'coverage'])
    assert.ok(key in data, key)
  assert.equal(data.websiteContacted, false)
  assert.deepEqual(data.indicators, []) // domain age never creates an indicator or score
  assert.equal('score' in data || 'score' in data.domainIntelligence, false)
})

test('failed, unsupported and rate-limited lookups are not reported as performed', async () => {
  const cases = [['unavailable', 'lookup_failed'], ['rate_limited', 'rate_limited'], ['unsupported', 'unsupported']]
  for (const [status, covStatus] of cases) {
    intelReply = () => ({ status, reason: 'x', registrableDomain: 'example.com', creationDate: null, ageDays: null, recentlyRegistered: null, registry: null, checkedAt: 'now', explanation: 'e' })
    const data = await ok('https://example.com/')
    assert.deepEqual(data.coverage.performed.map((c) => c.id), ['url_structure'])
    const row = data.coverage.notPerformed.find((c) => c.id === 'domain')
    assert.equal(row.status, covStatus)
    assert.ok(row.reason)
    assert.equal(data.indicators.length, 0) // URL-structure results still returned
  }
  intelReply = (host) => ({ status: 'no_creation_date', reason: 'no_creation_date', registrableDomain: host, creationDate: null, ageDays: null, recentlyRegistered: null, registry: 'rdap.test', checkedAt: 'now', explanation: 'e' })
  const data = await ok('https://example.com/')
  assert.equal(data.coverage.performed.find((c) => c.id === 'domain').outcome, 'no_creation_date')
  intelReply = defaultIntelReply // do not leak this fake reply into later tests
})

test('rejected URLs never trigger a registry lookup', async () => {
  const before = intelCalls.length
  await rejected('http://169.254.169.254/', 422, 'non_public_host')
  await rejected('ftp://example.com', 422, 'unsupported_protocol')
  assert.equal(intelCalls.length, before)
})

test('end to end with the real service and a mocked registry', async () => {
  const calls = []
  const getJson = async (url) => {
    calls.push(url)
    if (url.endsWith('dns.json')) return { services: [[['com'], ['https://rdap.test.example/com/']]] }
    return { objectClassName: 'domain', ldhName: 'example.com', events: [{ eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' }] }
  }
  const app = createApp({ domainIntel: createDomainIntel({ getJson }), tlsIntel: fakeTls, threatIntel: fakeThreat }).listen(0, '127.0.0.1')
  await new Promise((r) => app.once('listening', r))
  const b = `http://127.0.0.1:${app.address().port}/api/analyze`
  const send = async (url) => (await (await fetch(b, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }) })).json()).data
  const dom = await send('https://login.example.com/x')
  assert.equal(dom.domainIntelligence.registrableDomain, 'example.com')
  assert.equal(dom.domainIntelligence.status, 'available')
  assert.ok(calls.includes('https://rdap.test.example/com/domain/example.com'))
  const ip = await send('http://8.8.8.8/')
  assert.equal(ip.domainIntelligence.status, 'unsupported')
  assert.equal(ip.domainIntelligence.reason, 'ip_host')
  assert.equal(calls.length, 2) // bootstrap + one RDAP query; nothing for the IP host
  app.close()
})

test('legitimate brand subdomains are not flagged', async () => {
  assert.deepEqual((await ok('https://mail.google.com/mail')).indicators, [])
  assert.deepEqual((await ok('https://www.paypal.com/signin')).indicators, [])
})

test('invalid URLs are rejected', async () => {
  await rejected('', 422, 'invalid_url')
  await rejected('example.com', 422, 'invalid_url')
  await rejected('https://', 422, 'invalid_url')
  await rejected('https://exa mple.com', 422, 'invalid_url')
  await rejected('https://intranet', 422, 'invalid_url')
  await rejected('https://example.com.', 422, 'invalid_url')
  await rejected('https://example.com:99999', 422, 'invalid_url')
  await rejected('https://' + 'a'.repeat(2100) + '.com', 422, 'url_too_long')
})

test('only http and https are accepted', async () => {
  for (const u of ['ftp://example.com', 'javascript:alert(1)', 'file:///etc/passwd', 'data:text/html,hi', 'mailto:a@b.com', 'gopher://example.com'])
    await rejected(u, 422, 'unsupported_protocol')
})

test('private, local and internal hosts are rejected (SSRF guard)', async () => {
  for (const u of [
    'http://localhost', 'http://localhost:3001/api', 'http://app.localhost', 'http://127.0.0.1', 'http://127.1',
    'http://2130706433', 'http://0x7f.1', 'http://0.0.0.0', 'http://10.0.0.5', 'http://172.16.4.4', 'http://192.168.1.1',
    'http://169.254.169.254/latest/meta-data/', 'http://100.64.0.1', 'http://[::1]/', 'http://[::]/', 'http://[fe80::1]/',
    'http://[fd00::1]/', 'http://[::ffff:127.0.0.1]/', 'http://[::ffff:10.1.1.1]/', 'http://printer.local', 'http://db.internal',
  ]) await rejected(u, 422, 'non_public_host')
})

test('public IPs are analyzed and flagged', async () => {
  const data = await ok('http://8.8.8.8/login')
  assert.ok(ids(data).includes('ip_host'))
  assert.ok(ids(data).includes('insecure_scheme'))
  assert.equal(data.observations.find((o) => o.id === 'host_type').value, 'IPv4 address')
  const disguised = await ok('http://134744072/') // 8.8.8.8 written as one number
  assert.ok(ids(disguised).includes('numeric_obfuscation'))
  assert.equal(disguised.indicators.find((i) => i.id === 'numeric_obfuscation').severity, 'high')
})

test('suspicious URL patterns', async () => {
  const brand = await ok('https://paypal.com.secure-login.xyz/verify')
  assert.equal(brand.indicators.find((i) => i.id === 'brand_in_subdomain').severity, 'high')
  assert.ok(ids(brand).includes('uncommon_ending'))
  assert.equal(brand.indicators[0].severity, 'high') // sorted most severe first

  assert.ok(ids(await ok('https://paypal.com@evil-site.net/')).includes('embedded_credentials'))
  assert.ok(ids(await ok('https://xn--pple-43d.com/')).includes('punycode_host'))
  assert.ok(ids(await ok('https://paypal-secure-login.com/')).includes('brand_in_domain'))
  assert.ok(ids(await ok('https://a.b.c.d.example.org/')).includes('deep_subdomains'))
  assert.ok(ids(await ok('https://my-bank-secure-login-page.com/')).includes('many_hyphens'))
  assert.ok(ids(await ok('https://example.com:8443/')).includes('nonstandard_port'))
  assert.ok(ids(await ok('https://example.com/r?next=https://other.example')).includes('nested_url'))
  assert.ok(ids(await ok('https://bit.ly/abc123')).includes('link_shortener'))
  assert.ok(ids(await ok('https://example.com/account/verify/login')).includes('lure_words'))
  assert.ok(ids(await ok('https://example.com/' + 'a'.repeat(200))).includes('long_url'))
})

test('every indicator explains what, why and what to do', async () => {
  const data = await ok('http://paypal.com.secure-login.xyz:8080/verify')
  assert.ok(data.indicators.length >= 4)
  for (const i of data.indicators) {
    for (const k of ['id', 'severity', 'title', 'whatWasFound', 'whyItMatters', 'whatToDo']) assert.ok(i[k], `${i.id}.${k}`)
  }
})

test('malformed requests', async () => {
  let res = await post('{not json')
  assert.equal(res.status, 400)
  assert.equal((await res.json()).error.code, 'invalid_json')

  res = await post({ url: 'https://example.com' }, { 'Content-Type': 'text/plain' })
  assert.equal(res.status, 415)
  res = await fetch(`${base}/api/analyze`, { method: 'POST' })
  assert.equal(res.status, 415)

  for (const body of [{}, { link: 'x' }, { url: 123 }, { url: null }, { url: ['https://example.com'] }, []]) {
    res = await post(body)
    assert.equal(res.status, 400, JSON.stringify(body))
    assert.equal((await res.json()).error.code, 'invalid_request')
  }
  // Bare JSON strings/numbers are refused by the strict parser before reaching the route.
  for (const body of ['"just a string"', '123']) {
    res = await post(body)
    assert.equal(res.status, 400, body)
    assert.equal((await res.json()).ok, false)
  }

  res = await post({ url: 'https://example.com', pad: 'x'.repeat(5000) })
  assert.equal(res.status, 413)
  assert.equal((await res.json()).error.code, 'payload_too_large')
})

test('wrong method and unknown routes return JSON errors', async () => {
  let res = await fetch(`${base}/api/analyze`)
  assert.equal(res.status, 405)
  assert.equal(res.headers.get('allow'), 'POST')
  res = await fetch(`${base}/api/nope`)
  assert.equal(res.status, 404)
  assert.equal((await res.json()).error.code, 'not_found')
})

test('errors never leak internals; safe headers set', async () => {
  const res = await post({ url: 'http://localhost' })
  const text = await res.text()
  assert.ok(!/at .*\.js|stack|node_modules/i.test(text))
  assert.equal(res.headers.get('x-powered-by'), null)
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff')
})

test('rate limiting', async () => {
  const limited = createApp({ rateLimit: { max: 2, windowMs: 60_000 }, domainIntel: fakeIntel, tlsIntel: fakeTls, threatIntel: fakeThreat }).listen(0, '127.0.0.1')
  await new Promise((r) => limited.once('listening', r))
  const url = `http://127.0.0.1:${limited.address().port}/api/health`
  const statuses = []
  for (let i = 0; i < 3; i++) statuses.push((await fetch(url)).status)
  limited.close()
  assert.deepEqual(statuses, [200, 200, 429])
})

// ---------- Stage 4: TLS intelligence integration ----------
test('tlsIntelligence is a separate field; existing fields are untouched', async () => {
  tlsReply = (host) => tlsResult('valid', { hostname: host, connectionAttempted: true, connectionEstablished: true, chainVerified: true, hostnameMatches: true })
  const data = await ok('https://www.example.com/')
  assert.equal(data.tlsIntelligence.status, 'valid')
  assert.equal(data.domainIntelligence.status, 'available')
  for (const key of ['submittedUrl', 'normalizedUrl', 'analyzedAt', 'websiteContacted', 'observations', 'indicators', 'summary', 'coverage'])
    assert.ok(key in data, key)
  assert.deepEqual(data.indicators, []) // a certificate result never creates an indicator
  assert.equal('score' in data || 'score' in data.tlsIntelligence, false)
  assert.deepEqual(intelCalls.at(-1), 'www.example.com')
  assert.deepEqual(tlsCalls.at(-1), 'www.example.com')
  tlsReply = () => tlsResult('skipped', { reason: 'disabled' })
})

test('websiteContacted is true only when a connection was opened; page content is never fetched', async () => {
  tlsReply = () => tlsResult('valid', { connectionAttempted: true })
  let data = await ok('https://example.com/')
  assert.equal(data.websiteContacted, true)
  assert.equal(data.pageContentFetched, false)
  for (const status of ['unsupported', 'blocked_destination', 'dns_failure', 'skipped']) {
    tlsReply = () => tlsResult(status, { connectionAttempted: false })
    data = await ok('https://example.com/')
    assert.equal(data.websiteContacted, false, status)
    assert.equal(data.pageContentFetched, false)
  }
  tlsReply = () => tlsResult('connection_failed', { connectionAttempted: true })
  assert.equal((await ok('https://example.com/')).websiteContacted, true) // we did try to connect
  tlsReply = () => tlsResult('skipped', { reason: 'disabled' })
})

test('TLS coverage: answered checks are performed; skipped, unsupported, blocked and failed are not', async () => {
  const answered = ['valid', 'expired', 'not_yet_valid', 'hostname_mismatch', 'untrusted_chain', 'invalid_certificate']
  for (const status of answered) {
    tlsReply = () => tlsResult(status, { connectionAttempted: true })
    const data = await ok('https://example.com/')
    const row = data.coverage.performed.find((c) => c.id === 'tls')
    assert.equal(row.outcome, status)
    assert.equal(data.coverage.notPerformed.some((c) => c.id === 'tls'), false)
  }
  const notDone = [['unsupported', 'unsupported'], ['blocked_destination', 'blocked'], ['skipped', 'skipped'], ['dns_failure', 'check_failed'],
    ['connection_failed', 'check_failed'], ['timeout', 'check_failed'], ['error', 'check_failed']]
  for (const [status, cov] of notDone) {
    tlsReply = () => tlsResult(status)
    const data = await ok('https://example.com/')
    assert.equal(data.coverage.performed.some((c) => c.id === 'tls'), false, status)
    const row = data.coverage.notPerformed.find((c) => c.id === 'tls')
    assert.equal(row.status, cov, status)
    assert.ok(row.reason)
    assert.ok(data.coverage.performed.some((c) => c.id === 'url_structure'))
  }
  const data = await ok('https://example.com/')
  for (const id of ['reputation', 'website_signals'])
    assert.ok(data.coverage.notPerformed.find((c) => c.id === id && c.status === 'not_implemented'))
  tlsReply = () => tlsResult('skipped', { reason: 'disabled' })
})

test('a failing TLS check never fails the request or hides other results', async () => {
  for (const inspect of [async () => { throw new Error('boom /secret/path 10.0.0.1') }, () => { throw new Error('sync boom') }]) {
    const app = createApp({ domainIntel: fakeIntel, tlsIntel: { inspect }, threatIntel: fakeThreat }).listen(0, '127.0.0.1')
    await new Promise((r) => app.once('listening', r))
    const res = await fetch(`http://127.0.0.1:${app.address().port}/api/analyze`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: 'http://paypal.com.secure-login.xyz/verify' }),
    })
    const text = await res.text()
    app.close()
    assert.equal(res.status, 200)
    assert.ok(!/boom|secret|10\.0\.0\.1/.test(text))
    const data = JSON.parse(text).data
    assert.equal(data.tlsIntelligence.status, 'error')
    assert.equal(data.domainIntelligence.status, 'available')
    assert.ok(data.indicators.some((i) => i.id === 'brand_in_subdomain'))
    assert.equal(data.coverage.notPerformed.find((c) => c.id === 'tls').status, 'check_failed')
  }
})

test('rejected URLs never trigger a TLS check', async () => {
  const before = tlsCalls.length
  await rejected('http://localhost/', 422, 'non_public_host')
  await rejected('http://[::ffff:127.0.0.1]/', 422, 'non_public_host')
  await rejected('ftp://example.com', 422, 'unsupported_protocol')
  assert.equal(tlsCalls.length, before)
})

// ---------- Stage 5A: threat intelligence integration ----------
test('threatIntelligence is a separate field; existing fields and contact semantics are untouched', async () => {
  threatReply = () => threatResult('report_found', { domainReport: { status: 'found' }, urlReport: null })
  const data = await ok('https://www.example.com/')
  assert.equal(data.threatIntelligence.status, 'report_found')
  assert.equal(data.domainIntelligence.status, 'available')
  assert.equal(data.tlsIntelligence.status, 'skipped')
  for (const key of ['submittedUrl', 'normalizedUrl', 'analyzedAt', 'websiteContacted', 'observations', 'indicators', 'summary', 'coverage', 'pageContentFetched'])
    assert.ok(key in data, key)
  assert.equal(data.websiteContacted, false) // asking VirusTotal is not contact with the submitted site
  assert.deepEqual(data.indicators, []) // detections never become indicators here
  assert.equal(data.summary.indicatorsFound, 0)
  assert.equal('score' in data || 'verdict' in data || 'score' in data.threatIntelligence, false)
  threatReply = () => threatResult('not_configured', { reason: 'missing_api_key' })
})

test('the threat service gets the validated URL, host name and IP version, never raw input', async () => {
  await ok('https://User:pw@WWW.Example.com:8443/p?q=1#f')
  const arg = threatCalls.at(-1)
  assert.ok(arg.url instanceof URL)
  assert.equal(arg.hostname, 'www.example.com')
  assert.equal(arg.ipVersion, 0)
  await ok('http://8.8.8.8/')
  assert.equal(threatCalls.at(-1).ipVersion, 4)
})

test('threat coverage: answered lookups are performed; everything else is told apart', async () => {
  for (const status of ['report_found', 'no_report']) {
    threatReply = () => threatResult(status)
    const data = await ok('https://example.com/')
    assert.equal(data.coverage.performed.find((c) => c.id === 'threat_intelligence').outcome, status)
    assert.equal(data.coverage.notPerformed.some((c) => c.id === 'threat_intelligence'), false)
  }
  const notDone = [['not_configured', 'not_configured'], ['disabled', 'skipped'], ['unsupported', 'unsupported'], ['rate_limited', 'rate_limited'], ['quota_exceeded', 'quota_exceeded'],
    ['auth_failed', 'check_failed'], ['timeout', 'check_failed'], ['unavailable', 'check_failed'], ['error', 'check_failed']]
  for (const [status, cov] of notDone) {
    threatReply = () => threatResult(status)
    const data = await ok('https://example.com/')
    assert.equal(data.coverage.performed.some((c) => c.id === 'threat_intelligence'), false, status)
    const row = data.coverage.notPerformed.find((c) => c.id === 'threat_intelligence')
    assert.equal(row.status, cov, status)
    assert.ok(row.reason)
    assert.ok(data.coverage.performed.some((c) => c.id === 'url_structure'))
    assert.ok(data.coverage.notPerformed.find((c) => c.id === 'reputation' && c.status === 'not_implemented'))
  }
  threatReply = () => threatResult('not_configured', { reason: 'missing_api_key' })
})

test('a failing threat service never fails the request or hides other results', async () => {
  for (const lookup of [async () => { throw new Error('boom /secret 10.0.0.1 vt-key-123') }, () => { throw new Error('sync boom') }]) {
    const app = createApp({ domainIntel: fakeIntel, tlsIntel: fakeTls, threatIntel: { lookup } }).listen(0, '127.0.0.1')
    await new Promise((r) => app.once('listening', r))
    const res = await fetch(`http://127.0.0.1:${app.address().port}/api/analyze`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: 'http://paypal.com.secure-login.xyz/verify' }),
    })
    const text = await res.text()
    app.close()
    assert.equal(res.status, 200)
    assert.ok(!/boom|secret|10\.0\.0\.1|vt-key/.test(text))
    const data = JSON.parse(text).data
    assert.equal(data.threatIntelligence.status, 'error')
    assert.equal(data.threatIntelligence.disclosure.scanRequested, false)
    assert.equal(data.domainIntelligence.status, 'available')
    assert.ok(data.indicators.some((i) => i.id === 'brand_in_subdomain'))
    assert.equal(data.coverage.notPerformed.find((c) => c.id === 'threat_intelligence').status, 'check_failed')
  }
})

test('rejected URLs never trigger a threat lookup', async () => {
  const before = threatCalls.length
  await rejected('http://localhost/', 422, 'non_public_host')
  await rejected('http://169.254.169.254/', 422, 'non_public_host')
  await rejected('ftp://example.com', 422, 'unsupported_protocol')
  assert.equal(threatCalls.length, before)
})

test('without any injected services the default threat service reports "not_configured" when no key is set', async () => {
  const saved = process.env.VIRUSTOTAL_API_KEY
  delete process.env.VIRUSTOTAL_API_KEY
  try {
    const app = createApp({ domainIntel: fakeIntel, tlsIntel: fakeTls }).listen(0, '127.0.0.1')
    await new Promise((r) => app.once('listening', r))
    const res = await fetch(`http://127.0.0.1:${app.address().port}/api/analyze`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: 'https://example.com/' }) })
    const data = (await res.json()).data
    app.close()
    assert.equal(data.threatIntelligence.status, 'not_configured')
    assert.equal(data.coverage.notPerformed.find((c) => c.id === 'threat_intelligence').status, 'not_configured')
  } finally {
    if (saved !== undefined) process.env.VIRUSTOTAL_API_KEY = saved
  }
})
