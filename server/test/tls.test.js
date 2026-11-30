import { test, after } from 'node:test'
import assert from 'node:assert/strict'
import net from 'node:net'
import tls from 'node:tls'
import { EventEmitter } from 'node:events'
import { readFileSync } from 'node:fs'
import { createApp } from '../src/app.js'
import { createTlsIntel, parseCertDate, describeValidity, TLS_STATUSES, TLS_PORT } from '../src/tls/tlsIntel.js'

// Controlled local servers and stubs only: no live DNS, no public websites.
// Certificates in fixtures/tls are TEST-ONLY with fixed dates (see generate.sh).
const fx = (n) => readFileSync(new URL(`./fixtures/tls/${n}.pem`, import.meta.url))
const CA = fx('ca')
const HOST = 'valid.test.example'
const NOW = new Date('2026-10-02T12:00:00Z')
const PUBLIC = [{ address: '93.184.216.34', family: 4 }]

const cleanup = []
after(() => { for (const fn of cleanup) fn() })
const listen = (server) => new Promise((r) => server.listen(0, '127.0.0.1', () => r(server.address().port)))
function track(server) {
  const sockets = new Set()
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); s.on('error', () => {}) })
  cleanup.push(() => { for (const s of sockets) s.destroy(); server.close() })
  return server
}
async function tlsServer(name) {
  const received = { bytes: 0, connections: 0 }
  const server = track(tls.createServer({ cert: fx(`${name}.cert`), key: fx(`${name}.key`) }, (s) => {
    received.connections += 1
    s.on('data', (d) => { received.bytes += d.length })
    s.on('error', () => {})
    s.end()
  }))
  server.on('tlsClientError', () => {})
  return { port: await listen(server), received }
}
async function plainServer(onConn) {
  const server = track(net.createServer(onConn))
  return listen(server)
}
async function closedPort() {
  const s = net.createServer()
  const port = await listen(s)
  await new Promise((r) => s.close(r))
  return port
}

// Real tls.connect, redirected to a local server and trusting only the test CA.
// Everything else (servername, rejectUnauthorized) comes from the module under test.
function make({ port, resolve = async () => PUBLIC, now = () => NOW, connect, ...rest } = {}) {
  const calls = []
  const realConnect = connect ?? ((opts) => tls.connect({ ...opts, host: '127.0.0.1', port, ca: CA }))
  const wrapped = (opts) => { calls.push(opts); return realConnect(opts) }
  return { intel: createTlsIntel({ resolve, connect: wrapped, now, connectTimeoutMs: 1500, ...rest }), calls }
}
class FakeSocket extends EventEmitter {
  destroy() { this.destroyed = true }
}
const secureSocket = (cert, { authorized = true, protocol = 'TLSv1.3' } = {}) => () => {
  const s = new FakeSocket()
  s.authorized = authorized
  s.getPeerCertificate = () => cert
  s.getProtocol = () => protocol
  queueMicrotask(() => s.emit('secureConnect'))
  return s
}
const failingSocket = (code) => () => {
  const s = new FakeSocket()
  queueMicrotask(() => s.emit('error', Object.assign(new Error('x'), { code })))
  return s
}

// ---------- valid certificate ----------
test('valid certificate and matching host name', async () => {
  const { port, received } = await tlsServer('valid')
  let writes = 0
  const connect = (opts) => {
    const socket = tls.connect({ ...opts, host: '127.0.0.1', port, ca: CA })
    const write = socket.write.bind(socket)
    socket.write = (...a) => { writes += 1; return write(...a) } // spy: the module must never send application data
    return socket
  }
  const { intel } = make({ connect })
  const r = await intel.inspect(HOST)
  assert.equal(r.status, 'valid')
  assert.equal(writes, 0)
  assert.equal(r.reason, null)
  assert.equal(r.hostname, HOST)
  assert.equal(r.port, 443)
  assert.equal(r.connectionAttempted, true)
  assert.equal(r.connectionEstablished, true)
  assert.equal(r.chainVerified, true)
  assert.equal(r.hostnameMatches, true)
  assert.match(r.protocol, /^TLSv1\.[23]$/)
  assert.deepEqual(r.certificate.issuer, { commonName: 'WebTrust Test CA', organization: 'WebTrust Test Org', country: 'US' })
  assert.equal(r.certificate.validFrom, '2020-01-01T00:00:00.000Z')
  assert.equal(r.certificate.validTo, '2120-01-01T00:00:00.000Z')
  assert.equal(r.certificate.daysUntilExpiration, 34058) // 2026-10-02 -> 2120-01-01, UTC calendar days
  assert.equal(r.certificate.expirationStatus, 'valid')
  assert.deepEqual(r.certificate.names, [HOST])
  assert.equal(r.checkedAt, NOW.toISOString())
  assert.match(r.explanation, /does not show that a site is legitimate/)
  assert.equal(received.bytes, 0) // nothing was sent: no HTTP request, so no page and no redirects
})

test('the connection is pinned to the validated address; verification is enforced', async () => {
  const { port } = await tlsServer('valid')
  const { intel, calls } = make({ port })
  await intel.inspect(HOST)
  assert.equal(calls.length, 1)
  assert.deepEqual(calls[0], { host: '93.184.216.34', port: TLS_PORT, servername: HOST, rejectUnauthorized: true })
  assert.equal(calls[0].checkServerIdentity, undefined) // default hostname verification, not replaced
  assert.equal(calls[0].secureContext, undefined)
})

test('expiry days follow the injected UTC clock', async () => {
  const { port } = await tlsServer('valid')
  const a = await make({ port, now: () => new Date('2119-12-30T12:00:00Z') }).intel.inspect(HOST)
  assert.equal(a.status, 'valid')
  assert.equal(a.certificate.daysUntilExpiration, 2)
  const b = await make({ port, now: () => new Date('2119-12-31T23:59:59Z') }).intel.inspect(HOST)
  assert.equal(b.certificate.daysUntilExpiration, 1) // crosses a UTC midnight
  const late = await make({ port, now: () => new Date('2121-01-01T00:00:00Z') }).intel.inspect(HOST) // dates contradict the clock
  assert.equal(late.status, 'expired')
  assert.equal(late.reason, 'dates_indicate_expired')
  assert.equal(late.certificate.expirationStatus, 'expired')
})

// ---------- invalid certificates (real Node verification, real error codes) ----------
test('host name mismatch', async () => {
  const { port } = await tlsServer('wrongname')
  const r = await make({ port }).intel.inspect(HOST)
  assert.equal(r.status, 'hostname_mismatch')
  assert.equal(r.chainVerified, true) // Node checks the chain before the name
  assert.equal(r.hostnameMatches, false)
  assert.deepEqual(r.certificate.names, ['other.test.example'])
  assert.equal(r.certificate.issuer.commonName, 'WebTrust Test CA')
  assert.equal(r.certificate.validTo, '2120-01-01T00:00:00.000Z')
  assert.match(r.explanation, /does not cover this host/)
})

test('expired certificate', async () => {
  const { port } = await tlsServer('expired')
  const r = await make({ port }).intel.inspect(HOST)
  assert.equal(r.status, 'expired')
  assert.equal(r.connectionEstablished, true)
  assert.equal(r.chainVerified, false)
  assert.equal(r.hostnameMatches, null)
  assert.equal(r.certificate, null) // details are not read from a certificate that failed verification
  assert.match(r.explanation, /has expired/)
})

test('not-yet-valid certificate', async () => {
  const { port } = await tlsServer('notyet')
  const r = await make({ port }).intel.inspect(HOST)
  assert.equal(r.status, 'not_yet_valid')
  assert.equal(r.chainVerified, false)
  assert.equal(r.certificate, null)
})

test('untrusted chain: unknown authority and self-signed', async () => {
  for (const name of ['untrusted', 'selfsigned']) {
    const { port } = await tlsServer(name)
    const r = await make({ port }).intel.inspect(HOST)
    assert.equal(r.status, 'untrusted_chain', name)
    assert.equal(r.reason, 'untrusted_chain')
    assert.equal(r.chainVerified, false)
    assert.equal(r.certificate, null)
    assert.match(r.explanation, /trusted certificate authority/)
  }
})

test('verification can not be bypassed: even trusting nothing extra, a bad certificate is never "valid"', async () => {
  const { port } = await tlsServer('selfsigned')
  // Same server, but the client trusts only the default roots: still rejected.
  const connect = (opts) => tls.connect({ ...opts, host: '127.0.0.1', port })
  const r = await make({ connect }).intel.inspect(HOST)
  assert.notEqual(r.status, 'valid')
  assert.equal(r.status, 'untrusted_chain')
})

test('other verification errors are "invalid_certificate"; unconfirmed verification is never "valid"', async () => {
  const a = await make({ connect: failingSocket('CERT_REVOKED') }).intel.inspect(HOST)
  assert.equal(a.status, 'invalid_certificate')
  assert.equal(a.reason, 'verification_failed')
  const b = await make({ connect: secureSocket({ valid_from: 'Jan  1 00:00:00 2026 GMT', valid_to: 'Jan  1 00:00:00 2027 GMT' }, { authorized: false }) }).intel.inspect(HOST)
  assert.equal(b.status, 'invalid_certificate')
  assert.equal(b.reason, 'verification_not_confirmed')
  assert.equal(b.certificate, null)
})

// ---------- missing / odd certificate fields ----------
test('missing certificate fields are null, not invented', async () => {
  const none = await make({ connect: secureSocket({}) }).intel.inspect(HOST)
  assert.equal(none.status, 'invalid_certificate')
  assert.equal(none.reason, 'certificate_unreadable')
  assert.equal(none.certificate, null)

  const datesOnly = await make({ connect: secureSocket({ valid_from: 'Jan  1 00:00:00 2026 GMT', valid_to: 'Jan  1 00:00:00 2027 GMT' }) }).intel.inspect(HOST)
  assert.equal(datesOnly.status, 'valid')
  assert.equal(datesOnly.certificate.issuer, null)
  assert.deepEqual(datesOnly.certificate.names, [])
  assert.equal(datesOnly.certificate.daysUntilExpiration, 91)

  const noDates = await make({ connect: secureSocket({ issuer: { CN: 'Some CA' } }) }).intel.inspect(HOST)
  assert.equal(noDates.status, 'valid')
  assert.equal(noDates.certificate.validFrom, null)
  assert.equal(noDates.certificate.validTo, null)
  assert.equal(noDates.certificate.daysUntilExpiration, null)
  assert.equal(noDates.certificate.expirationStatus, 'unknown')
  assert.match(noDates.explanation, /validity dates were not available/)

  const badDates = await make({ connect: secureSocket({ issuer: { CN: 'CA' }, valid_from: 'garbage', valid_to: '2027-01-01' }) }).intel.inspect(HOST)
  assert.equal(badDates.certificate.validTo, null)
  assert.equal(badDates.certificate.expirationStatus, 'unknown')
})

test('certificate text is sanitized and bounded', async () => {
  const cert = { issuer: { CN: `Evil\u0000CA\n${'x'.repeat(500)}`, O: 'Org' }, valid_from: 'Jan  1 00:00:00 2026 GMT', valid_to: 'Jan  1 00:00:00 2027 GMT',
    subjectaltname: `DNS:${HOST}, IP Address:1.2.3.4, ${Array.from({ length: 30 }, (_, i) => `DNS:n${i}.example.com`).join(', ')}` }
  const r = await make({ connect: secureSocket(cert) }).intel.inspect(HOST)
  assert.ok(r.certificate.issuer.commonName.length <= 200)
  assert.ok(!/[\u0000-\u001f]/.test(r.certificate.issuer.commonName))
  assert.equal(r.certificate.names.length, 10)
  assert.ok(!r.certificate.names.includes('1.2.3.4'))
})

// ---------- date maths ----------
test('certificate dates are parsed strictly as UTC', () => {
  assert.equal(parseCertDate('Jan  1 00:00:00 2020 GMT').toISOString(), '2020-01-01T00:00:00.000Z')
  assert.equal(parseCertDate('Dec 31 23:59:59 2099 GMT').toISOString(), '2099-12-31T23:59:59.000Z')
  assert.equal(parseCertDate('Feb 29 12:00:00 2024 GMT').toISOString(), '2024-02-29T12:00:00.000Z')
  for (const bad of ['', 'garbage', 'Foo  1 00:00:00 2020 GMT', 'Feb 30 00:00:00 2020 GMT', 'Feb 29 00:00:00 2023 GMT', 'Jan  1 25:00:00 2020 GMT', 'Jan 1 00:00:00 2020 PST', null, undefined, 5, {}])
    assert.equal(parseCertDate(bad), null, String(bad))
})

test('expiration status and day counts, including UTC boundaries', () => {
  const d = (s) => new Date(s)
  const v = (from, to, now) => describeValidity(from && d(from), to && d(to), d(now))
  assert.deepEqual(v('2026-01-01T00:00:00Z', '2026-10-02T23:59:59Z', '2026-10-02T00:00:01Z'), { state: 'valid', days: 0 })
  assert.deepEqual(v('2026-01-01T00:00:00Z', '2026-10-02T12:00:00Z', '2026-10-02T12:00:00Z'), { state: 'valid', days: 0 }) // exactly at expiry
  assert.deepEqual(v('2026-01-01T00:00:00Z', '2026-10-02T12:00:00Z', '2026-10-02T12:00:00.001Z'), { state: 'expired', days: 0 }) // same day, already expired
  assert.deepEqual(v('2026-01-01T00:00:00Z', '2026-10-03T00:00:01Z', '2026-10-02T23:59:59Z'), { state: 'valid', days: 1 })
  assert.deepEqual(v('2026-01-01T00:00:00Z', '2026-09-30T10:00:00Z', '2026-10-02T09:00:00Z'), { state: 'expired', days: -2 })
  assert.deepEqual(v('2024-01-01T00:00:00Z', '2024-03-01T00:00:00Z', '2024-02-28T10:00:00Z'), { state: 'valid', days: 2 }) // leap year
  assert.deepEqual(v('2023-01-01T00:00:00Z', '2023-03-01T00:00:00Z', '2023-02-28T10:00:00Z'), { state: 'valid', days: 1 })
  assert.deepEqual(v('2025-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2025-12-31T23:59:59Z'), { state: 'valid', days: 1 }) // year boundary
  assert.equal(v('2027-01-01T00:00:00Z', '2028-01-01T00:00:00Z', '2026-10-02T00:00:00Z').state, 'not_yet_valid')
  assert.equal(v('2026-10-02T12:00:00Z', '2028-01-01T00:00:00Z', '2026-10-02T12:00:00Z').state, 'valid') // exactly at start
  assert.deepEqual(v(null, '2027-01-01T00:00:00Z', '2026-10-02T00:00:00Z'), { state: 'unknown', days: 91 })
  assert.deepEqual(v(null, null, '2026-10-02T00:00:00Z'), { state: 'unknown', days: null })
})

// ---------- network failures ----------
test('DNS failures', async () => {
  const cases = [[{ code: 'ENOTFOUND' }, 'not_found'], [{ code: 'ENODATA' }, 'not_found'], [{ code: 'EAI_AGAIN' }, 'dns_error'], [new Error('weird'), 'dns_error']]
  for (const [err, reason] of cases) {
    const { intel, calls } = make({ resolve: async () => { throw err } })
    const r = await intel.inspect(HOST)
    assert.equal(r.status, 'dns_failure')
    assert.equal(r.reason, reason)
    assert.equal(r.connectionAttempted, false)
    assert.equal(calls.length, 0)
  }
  for (const empty of [[], null, undefined, [{ nope: 1 }]]) {
    const r = await make({ resolve: async () => empty }).intel.inspect(HOST)
    assert.equal(r.reason, 'no_addresses')
  }
  const slow = await make({ resolve: () => new Promise(() => {}), dnsTimeoutMs: 40 }).intel.inspect(HOST)
  assert.equal(slow.status, 'dns_failure')
  assert.equal(slow.reason, 'dns_timeout')
})

test('connection refused', async () => {
  const { intel, calls } = make({ port: await closedPort() })
  const r = await intel.inspect(HOST)
  assert.equal(r.status, 'connection_failed')
  assert.equal(r.reason, 'connection_refused')
  assert.equal(r.connectionAttempted, true)
  assert.equal(r.connectionEstablished, false)
  assert.equal(r.certificate, null)
  assert.equal(calls.length, 1)
})

test('connection timeout', async () => {
  const port = await plainServer(() => {}) // accepts, then never answers the handshake
  const t0 = Date.now()
  const r = await make({ port, connectTimeoutMs: 150 }).intel.inspect(HOST)
  assert.equal(r.status, 'timeout')
  assert.equal(r.reason, 'connect_timeout')
  assert.equal(r.connectionAttempted, true)
  assert.ok(Date.now() - t0 < 1500)
})

test('overall deadline stops everything and destroys the socket', async () => {
  const sockets = []
  const connect = () => { const s = new FakeSocket(); sockets.push(s); return s } // never connects
  const r = await make({ connect, connectTimeoutMs: 5000, overallTimeoutMs: 80 }).intel.inspect(HOST)
  assert.equal(r.status, 'timeout')
  assert.equal(r.reason, 'overall_deadline')
  assert.equal(sockets[0].destroyed, true)
})

test('server that is not TLS, and a server that resets the connection', async () => {
  const notTls = await plainServer((s) => s.end('HTTP/1.0 400 Bad Request\r\n\r\n'))
  const a = await make({ port: notTls }).intel.inspect(HOST)
  assert.equal(a.status, 'connection_failed')
  assert.equal(a.reason, 'tls_handshake_failed')
  const reset = await plainServer((s) => s.destroy())
  const b = await make({ port: reset }).intel.inspect(HOST)
  assert.equal(b.status, 'connection_failed')
  assert.ok(['connection_reset', 'tls_handshake_failed'].includes(b.reason), b.reason)
})

test('error codes map to stable reasons without leaking raw errors', async () => {
  const cases = [['ECONNREFUSED', 'connection_refused'], ['ECONNRESET', 'connection_reset'], ['EHOSTUNREACH', 'host_unreachable'],
    ['ENETUNREACH', 'host_unreachable'], ['EPROTO', 'tls_handshake_failed'], ['ERR_SSL_WRONG_VERSION_NUMBER', 'tls_handshake_failed'], ['SOMETHING_ELSE', 'connection_error'], [undefined, 'connection_error']]
  for (const [code, reason] of cases) {
    const r = await make({ connect: failingSocket(code) }).intel.inspect(HOST)
    assert.equal(r.status, 'connection_failed', String(code))
    assert.equal(r.reason, reason, String(code))
  }
  const sync = await make({ connect: () => { throw new Error('bad options') } }).intel.inspect(HOST)
  assert.equal(sync.status, 'connection_failed')
  assert.ok(!JSON.stringify(sync).includes('bad options'))
})

test('several addresses: falls through failures, stops at the first certificate answer, caps attempts', async () => {
  const good = await tlsServer('valid')
  const dead = await closedPort()
  const ports = { '93.184.216.1': dead, '93.184.216.2': good.port }
  const calls = []
  const connect = (opts) => { calls.push(opts.host); return tls.connect({ ...opts, host: '127.0.0.1', port: ports[opts.host], ca: CA }) }
  const resolve = async () => [{ address: '93.184.216.1', family: 4 }, { address: '93.184.216.2', family: 4 }]
  const r = await createTlsIntel({ resolve, connect, now: () => NOW }).inspect(HOST)
  assert.equal(r.status, 'valid')
  assert.deepEqual(calls, ['93.184.216.1', '93.184.216.2'])

  const many = Array.from({ length: 6 }, (_, i) => ({ address: `93.184.216.${10 + i}`, family: 4 }))
  const seen = []
  const refuse = (opts) => { seen.push(opts.host); return failingSocket('ECONNREFUSED')() }
  const f = await createTlsIntel({ resolve: async () => many, connect: refuse, now: () => NOW }).inspect(HOST)
  assert.equal(f.reason, 'connection_refused')
  assert.equal(seen.length, 3)

  const dup = []
  await createTlsIntel({ resolve: async () => [PUBLIC[0], PUBLIC[0]], connect: (o) => { dup.push(o.host); return failingSocket('ECONNREFUSED')() } }).inspect(HOST)
  assert.equal(dup.length, 1)
})

// ---------- destination safety ----------
test('unsupported destinations are never resolved or contacted', async () => {
  const cases = [['8.8.8.8', 'ip_host'], ['2001:4860:4860::8888', 'ip_host'], ['user.github.io', 'shared_hosting_suffix'], ['co.uk', 'invalid_domain'],
    ['com', 'invalid_domain'], ['a/b.com', 'invalid_domain'], ['exa mple.com', 'invalid_domain'], ['user@example.com', 'invalid_domain'], ['example.com:8443', 'invalid_domain'], ['', 'invalid_domain']]
  for (const [host, reason] of cases) {
    let touched = 0
    const intel = createTlsIntel({ resolve: async () => { touched += 1; return PUBLIC }, connect: () => { touched += 1; return new FakeSocket() }, now: () => NOW })
    const r = await intel.inspect(host)
    assert.equal(r.status, 'unsupported', host)
    assert.equal(r.reason, reason, host)
    assert.equal(r.connectionAttempted, false)
    assert.equal(touched, 0, `${host} must not be resolved or contacted`)
  }
})

test('hosts resolving to private, loopback, link-local or reserved addresses are refused', async () => {
  const unsafe = ['127.0.0.1', '10.1.2.3', '172.16.0.9', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', '198.18.0.1', '192.0.2.1',
    '::1', '::', 'fe80::1', 'fc00::1', 'fd12::1', 'ff02::1', '::ffff:7f00:1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '64:ff9b::7f00:1', '2002:7f00:1::', '2001:db8::1']
  for (const address of unsafe) {
    const { intel, calls } = make({ resolve: async () => [{ address, family: address.includes(':') ? 6 : 4 }] })
    const r = await intel.inspect(HOST)
    assert.equal(r.status, 'blocked_destination', address)
    assert.equal(r.connectionAttempted, false)
    assert.equal(calls.length, 0, address)
    assert.ok(!JSON.stringify(r).includes(address), 'the internal address must not appear in the response')
  }
})

test('one unsafe address among several blocks the whole host (no cherry-picking)', async () => {
  for (const order of [[PUBLIC[0], { address: '192.168.1.5', family: 4 }], [{ address: '192.168.1.5', family: 4 }, PUBLIC[0]], [PUBLIC[0], { address: '::1', family: 6 }]]) {
    const { intel, calls } = make({ resolve: async () => order })
    const r = await intel.inspect(HOST)
    assert.equal(r.status, 'blocked_destination')
    assert.equal(calls.length, 0)
  }
})

test('disabled and busy: skipped without side effects, then recovers', async () => {
  const off = make({ enabled: false })
  const d = await off.intel.inspect(HOST)
  assert.equal(d.status, 'skipped')
  assert.equal(d.reason, 'disabled')
  assert.equal(off.calls.length, 0)

  const { port } = await tlsServer('valid')
  let release
  const gate = new Promise((r) => { release = r })
  const { intel } = make({ port, resolve: () => gate, maxConcurrent: 2, dnsTimeoutMs: 5000 })
  const first = [intel.inspect(HOST), intel.inspect(HOST)]
  const third = await intel.inspect(HOST)
  assert.equal(third.status, 'skipped')
  assert.equal(third.reason, 'busy')
  release(PUBLIC)
  assert.deepEqual((await Promise.all(first)).map((x) => x.status), ['valid', 'valid'])
  assert.equal((await intel.inspect(HOST)).status, 'valid') // capacity is released afterwards
})

// ---------- result shape ----------
test('every result has the same keys, only known statuses, and leaks nothing internal', async () => {
  const results = [
    await make({ port: (await tlsServer('valid')).port }).intel.inspect(HOST),
    await make({ port: (await tlsServer('expired')).port }).intel.inspect(HOST),
    await make({ port: await closedPort() }).intel.inspect(HOST),
    await make({ resolve: async () => { throw { code: 'ENOTFOUND' } } }).intel.inspect(HOST),
    await make({ resolve: async () => [{ address: '10.0.0.1', family: 4 }] }).intel.inspect(HOST),
    await createTlsIntel({ enabled: false }).inspect(HOST),
    await createTlsIntel().inspect('8.8.8.8'),
  ]
  const keys = Object.keys(results[0]).sort()
  for (const r of results) {
    assert.deepEqual(Object.keys(r).sort(), keys)
    assert.ok(TLS_STATUSES.includes(r.status), r.status)
    assert.ok(r.explanation.length > 20)
    assert.equal('score' in r || 'verdict' in r, false)
    const text = JSON.stringify(r)
    assert.ok(!/127\.0\.0\.1|10\.0\.0\.1|93\.184|ECONN|ENOTFOUND|node:|\/home\/|at .*\.js/.test(text), text)
  }
})

// ---------- end to end through the real API ----------
test('API with the real TLS service: the check runs, the page is never requested, other results survive', async () => {
  const { port, received } = await tlsServer('wrongname')
  const { intel } = make({ port })
  const domain = { lookup: async () => ({ status: 'unavailable', reason: 'timeout', registrableDomain: 'test.example', creationDate: null, ageDays: null, recentlyRegistered: null, registry: null, checkedAt: NOW.toISOString(), explanation: 'e' }) }
  const app = createApp({ domainIntel: domain, tlsIntel: intel, threatIntel: { lookup: async () => { throw new Error('threat intelligence must not be needed here') } } }).listen(0, '127.0.0.1')
  await new Promise((r) => app.once('listening', r))
  const res = await fetch(`http://127.0.0.1:${app.address().port}/api/analyze`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: `http://${HOST}:8080/login` }),
  })
  const data = (await res.json()).data
  app.close()
  assert.equal(res.status, 200)
  assert.equal(data.tlsIntelligence.status, 'hostname_mismatch')
  assert.equal(data.tlsIntelligence.port, 443) // the URL's http scheme and :8080 did not change the target
  assert.equal(data.websiteContacted, true)
  assert.equal(data.pageContentFetched, false)
  assert.equal(received.bytes, 0)
  assert.ok(data.indicators.some((i) => i.id === 'insecure_scheme') && data.indicators.some((i) => i.id === 'nonstandard_port')) // URL checks intact
  assert.equal(data.coverage.performed.find((c) => c.id === 'tls').outcome, 'hostname_mismatch')
  assert.equal(data.coverage.notPerformed.find((c) => c.id === 'domain').status, 'lookup_failed')
})
