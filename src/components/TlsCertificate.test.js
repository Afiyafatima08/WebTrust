import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

// Renders the real components to HTML: no browser, no network, no new dependencies.
let vite, TlsCertificate, AnalysisResults
before(async () => {
  vite = await createServer({ root: fileURLToPath(new URL('../..', import.meta.url)), server: { middlewareMode: true }, appType: 'custom', logLevel: 'error' })
  TlsCertificate = (await vite.ssrLoadModule('/src/components/TlsCertificate.jsx')).default
  AnalysisResults = (await vite.ssrLoadModule('/src/components/AnalysisResults.jsx')).default
})
after(() => vite.close())

const text = (html) => html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')
const renderTls = (data) => renderToStaticMarkup(React.createElement(TlsCertificate, { data }))
const renderAll = (data) => renderToStaticMarkup(React.createElement(AnalysisResults, { data, onReset() {} }))

// Payloads shaped exactly like the backend's tlsIntelligence results.
const CERT = { issuer: { commonName: 'Example Issuing CA', organization: 'Example Trust Co', country: 'US' }, validFrom: '2025-11-01T00:00:00.000Z',
  validTo: '2026-12-01T23:59:59.000Z', daysUntilExpiration: 60, expirationStatus: 'valid', names: ['shop.acme-shop.net', 'acme-shop.net'] }
const base = { reason: null, hostname: 'shop.acme-shop.net', port: 443, connectionAttempted: false, connectionEstablished: null, chainVerified: null,
  hostnameMatches: null, protocol: null, certificate: null, checkedAt: '2026-10-02T12:00:00.000Z', explanation: 'Backend TLS explanation.' }
const answered = { connectionAttempted: true, connectionEstablished: true }
const FIXTURES = {
  valid: { ...base, ...answered, status: 'valid', chainVerified: true, hostnameMatches: true, protocol: 'TLSv1.3', certificate: CERT },
  expired: { ...base, ...answered, status: 'expired', reason: 'cert_has_expired', chainVerified: false },
  not_yet_valid: { ...base, ...answered, status: 'not_yet_valid', reason: 'cert_not_yet_valid', chainVerified: false },
  hostname_mismatch: { ...base, ...answered, status: 'hostname_mismatch', reason: 'hostname_mismatch', chainVerified: true, hostnameMatches: false,
    certificate: { ...CERT, names: ['other.example.org'] } },
  untrusted_chain: { ...base, ...answered, status: 'untrusted_chain', reason: 'untrusted_chain', chainVerified: false },
  invalid_certificate: { ...base, ...answered, status: 'invalid_certificate', reason: 'certificate_unreadable', chainVerified: true, hostnameMatches: true, protocol: 'TLSv1.3' },
  unsupported: { ...base, status: 'unsupported', reason: 'ip_host', hostname: null },
  blocked_destination: { ...base, status: 'blocked_destination', reason: 'non_public_address' },
  dns_failure: { ...base, status: 'dns_failure', reason: 'not_found' },
  connection_failed: { ...base, status: 'connection_failed', reason: 'connection_refused', connectionAttempted: true, connectionEstablished: false },
  timeout: { ...base, status: 'timeout', reason: 'connect_timeout', connectionAttempted: true, connectionEstablished: false },
  skipped: { ...base, status: 'skipped', reason: 'disabled' },
  error: { ...base, status: 'error', reason: 'internal_error' },
}
const HEADLINES = {
  valid: 'The certificate passed standard checks', expired: 'The certificate has expired', not_yet_valid: 'The certificate is not valid yet',
  hostname_mismatch: 'The certificate was issued for different names', untrusted_chain: 'The certificate is not from a trusted authority',
  invalid_certificate: 'The certificate failed verification', unsupported: 'This check does not apply to this address',
  blocked_destination: 'No connection was made to this host', dns_failure: 'The host name could not be looked up',
  connection_failed: 'A secure connection could not be made', timeout: 'The server did not respond in time',
  skipped: 'The certificate check was skipped', error: 'The certificate check could not be completed',
}

function payload({ tls, coverage } = {}) {
  return {
    submittedUrl: 'https://shop.acme-shop.net/', normalizedUrl: 'https://shop.acme-shop.net/', analyzedAt: '2026-10-02T12:00:00.000Z', websiteContacted: false, pageContentFetched: false,
    observations: [{ id: 'hostname', label: 'Host', value: 'shop.acme-shop.net' }],
    indicators: [{ id: 'ip_host', severity: 'medium', title: 'Test indicator title', whatWasFound: 'found', whyItMatters: 'why', whatToDo: 'do', evidence: [] }],
    domainIntelligence: { status: 'available', reason: null, registrableDomain: 'acme-shop.net', creationDate: '2019-03-03T10:00:00.000Z', ageDays: 2404, recentlyRegistered: false,
      registry: 'rdap.registry.test', checkedAt: '2026-10-02T12:00:00.000Z', explanation: 'Domain explanation from the backend.' },
    tlsIntelligence: tls,
    summary: { indicatorsFound: 1, bySeverity: { high: 0, medium: 1, low: 0, info: 0 }, note: 'Backend summary note.' },
    coverage: coverage ?? {
      performed: [{ id: 'url_structure', label: 'URL structure' }, { id: 'domain', label: 'Domain registration and age', outcome: 'available' }, { id: 'tls', label: 'Security certificate (SSL/TLS)', outcome: tls?.status }],
      notPerformed: [{ id: 'reputation', label: 'Reputation', status: 'not_implemented', reason: 'This check is not available yet.' }],
    },
  }
}

test('every status renders its own headline, label and the backend explanation', () => {
  for (const [status, fixture] of Object.entries(FIXTURES)) {
    const t = text(renderTls(fixture))
    assert.ok(t.includes('SSL/TLS certificate'), status)
    assert.ok(t.includes(HEADLINES[status]), `${status}: ${t.slice(0, 160)}`)
    assert.ok(t.includes('Backend TLS explanation.'), status)
    for (const bad of ['undefined', 'null', 'NaN', '[object']) assert.ok(!t.includes(bad), `${status} leaked "${bad}"`)
  }
})

test('valid certificate: real values in the existing card and grid pattern', () => {
  const html = renderTls(FIXTURES.valid)
  const t = text(html)
  for (const s of ['Valid', 'Connection established Yes', 'Certificate chain verified Yes', 'Matches host name Yes', 'Certificate covers shop.acme-shop.net, acme-shop.net',
    'Issuer Example Issuing CA · Example Trust Co · US', 'Valid from November 1, 2025', 'Expires December 1, 2026', 'Days until expiration 60 days', 'TLS version TLSv1.3',
    'Host checked shop.acme-shop.net (port 443)', 'Checked at '])
    assert.ok(t.includes(s), s)
  assert.ok(html.includes('<h2 id="tls-heading"') && html.includes('aria-labelledby="tls-heading"') && html.includes('<dl') && html.includes('<dt'))
  assert.ok(html.includes('rounded-2xl border border-white/10 bg-plum-900/60') && html.includes('sm:grid-cols-2')) // same card and grid as the domain section
  assert.ok(html.includes('break-words')) // long values wrap instead of overflowing
  assert.ok(html.includes('border-mint/40'))
})

test('a different response renders different values', () => {
  const t = text(renderTls({ ...FIXTURES.valid, certificate: { ...CERT, issuer: { commonName: 'Other CA' }, validTo: '2027-03-15T00:00:00.000Z', daysUntilExpiration: 164, names: ['x.example.net'] }, protocol: 'TLSv1.2' }))
  assert.ok(t.includes('Other CA') && t.includes('March 15, 2027') && t.includes('164 days') && t.includes('TLSv1.2') && t.includes('x.example.net'))
  assert.ok(!t.includes('Example Issuing CA') && !t.includes('December 1, 2026'))
})

test('hostname mismatch: chain Yes, name No, certificate names shown, amber', () => {
  const html = renderTls(FIXTURES.hostname_mismatch)
  const t = text(html)
  assert.ok(t.includes('Certificate chain verified Yes') && t.includes('Matches host name No'))
  assert.ok(t.includes('Certificate covers other.example.org') && t.includes('Issuer Example Issuing CA'))
  assert.ok(html.includes('border-amberx/40'))
})

test('expired and not-yet-valid (no certificate details): placeholders, chain No, name not determined', () => {
  for (const status of ['expired', 'not_yet_valid', 'untrusted_chain']) {
    const t = text(renderTls(FIXTURES[status]))
    assert.ok(t.includes('Connection established Yes'), status)
    assert.ok(t.includes('Certificate chain verified No'), status)
    assert.ok(t.includes('Matches host name Not determined'), status)
    for (const label of ['Issuer', 'Valid from', 'Expires', 'Days until expiration', 'TLS version']) assert.ok(t.includes(`${label} Unavailable`), `${status} ${label}`)
    assert.ok(!t.includes('Certificate covers'))
  }
})

test('expiry wording when the dates contradict the clock', () => {
  const t = (cert) => text(renderTls({ ...FIXTURES.valid, status: 'expired', certificate: { ...CERT, ...cert } }))
  assert.ok(t({ daysUntilExpiration: -3, expirationStatus: 'expired' }).includes('Days until expiration Expired 3 days ago'))
  assert.ok(t({ daysUntilExpiration: 0, expirationStatus: 'expired' }).includes('Days until expiration Expired today'))
  assert.ok(text(renderTls({ ...FIXTURES.valid, certificate: { ...CERT, daysUntilExpiration: 0 } })).includes('Expires today (UTC)'))
})

test('null or missing certificate details never become invented values', () => {
  const sparse = { ...FIXTURES.valid, certificate: { issuer: null, validFrom: null, validTo: null, daysUntilExpiration: null, expirationStatus: 'unknown', names: [] }, protocol: null, checkedAt: null }
  const t = text(renderTls(sparse))
  for (const label of ['Issuer', 'Valid from', 'Expires', 'Days until expiration', 'TLS version', 'Checked at']) assert.ok(t.includes(`${label} Unavailable`), label)
  assert.ok(!/\d+ days/.test(t) && !/(19|20|21)\d\d/.test(t.replace(/Backend TLS explanation\./, '')))
  assert.ok(t.includes('Connection established Yes')) // facts that were reported are still shown
  assert.ok(text(renderTls({ status: 'valid' })).includes('Connection established Not attempted'))
})

test('failed, timed-out, skipped, unsupported and blocked checks: neutral styling and honest connection rows', () => {
  for (const status of ['unsupported', 'blocked_destination', 'dns_failure', 'skipped', 'error']) {
    const html = renderTls(FIXTURES[status])
    const t = text(html)
    assert.ok(t.includes('Connection established Not attempted') && t.includes('Certificate chain verified Not attempted'), status)
    assert.ok(html.includes('border-white/20') && !html.includes('border-amberx') && !html.includes('border-mint'), status)
    assert.ok(!/\d+ days/.test(t), status)
  }
  for (const status of ['connection_failed', 'timeout']) {
    const html = renderTls(FIXTURES[status])
    assert.ok(text(html).includes('Connection established No'), status)
    assert.ok(text(html).includes('Certificate chain verified Not determined'), status)
    assert.ok(html.includes('border-white/20') && !html.includes('border-amberx'), status)
  }
  assert.ok(text(renderTls(FIXTURES.unsupported)).includes('Host checked Not applicable'))
})

test('no dramatic colours, no score, no verdict, for any status', () => {
  for (const [status, fixture] of Object.entries(FIXTURES)) {
    const html = renderTls(fixture)
    assert.ok(!/red-\d|bg-red|text-red|border-red/.test(html), `${status} uses red`)
    assert.ok(!/trust score|verdict|\b\d+\s*\/\s*100|safe to use|\bis safe\b|malicious|dangerous|\bunsafe\b/i.test(text(html)), status)
  }
})

test('unknown or missing tlsIntelligence: neutral fallback or no section', () => {
  assert.ok(text(renderTls({ ...FIXTURES.valid, status: 'brand_new_status' })).includes('The result could not be interpreted'))
  for (const missing of [undefined, null]) assert.equal(renderTls(missing), '')
})

test('coverage list words each TLS outcome, not just "Checked"', () => {
  const cases = { valid: 'Completed: certificate valid', expired: 'Completed: certificate expired', not_yet_valid: 'Completed: not yet valid', hostname_mismatch: 'Completed: name mismatch',
    untrusted_chain: 'Completed: not trusted', invalid_certificate: 'Completed: certificate invalid' }
  for (const [status, label] of Object.entries(cases)) {
    const t = text(renderAll(payload({ tls: FIXTURES[status] })))
    assert.ok(t.includes(`Security certificate (SSL/TLS) ${label}`), status)
  }
  const expired = renderAll(payload({ tls: FIXTURES.expired }))
  assert.ok(expired.includes('text-amberx') && text(expired).includes('Security certificate (SSL/TLS) Completed: certificate expired'))
  assert.ok(!text(expired).includes('Security certificate (SSL/TLS) Checked'))
})

test('coverage list: failed, unsupported, blocked, skipped and not-implemented are told apart', () => {
  const tlsRow = (status, reason) => ({ id: 'tls', label: 'Security certificate (SSL/TLS)', status, reason })
  const cov = (row) => ({ performed: [{ id: 'url_structure', label: 'URL structure' }], notPerformed: [row, { id: 'reputation', label: 'Reputation', status: 'not_implemented', reason: 'x' }] })
  const out = (row, tls) => text(renderAll(payload({ tls, coverage: cov(row) })))
  assert.ok(out(tlsRow('check_failed', 'ignored'), FIXTURES.timeout).includes('Security certificate (SSL/TLS) Attempted, but failed'))
  assert.ok(out(tlsRow('unsupported', 'Not supported for this address.'), FIXTURES.unsupported).includes('Not supported for this address.'))
  assert.ok(out(tlsRow('blocked', 'Not checked: the host resolves to a non-public address.'), FIXTURES.blocked_destination).includes('Not checked: the host resolves to a non-public address.'))
  assert.ok(out(tlsRow('skipped', 'This check is turned off on this server.'), FIXTURES.skipped).includes('This check is turned off on this server.'))
  const t = out(tlsRow('check_failed', 'x'), FIXTURES.timeout)
  assert.ok(t.includes('Reputation Not implemented yet'))
})

test('top notice: accurate, naturally worded, never claims safety', () => {
  const all = text(renderAll(payload({ tls: FIXTURES.valid })))
  assert.ok(all.includes('Completed checks: URL structure, domain registration and SSL/TLS certificate'))
  assert.ok(!/sSL|dOMAIN/.test(all))
  assert.ok(all.includes('nothing here says whether the site is safe'))
  assert.ok(!all.includes('Only URL structure'))

  const failedCov = { performed: [{ id: 'url_structure', label: 'URL structure' }], notPerformed: [
    { id: 'domain', label: 'Domain registration and age', status: 'lookup_failed', reason: 'r' }, { id: 'tls', label: 'Security certificate (SSL/TLS)', status: 'unsupported', reason: 'r' }] }
  const t = text(renderAll(payload({ tls: FIXTURES.unsupported, coverage: failedCov })))
  assert.ok(t.includes('Completed check: URL structure'))
  assert.ok(t.includes('Attempted but not completed: domain registration.'))
  assert.ok(t.includes('Not run: SSL/TLS certificate.'))
})

test('placement and contact wording', () => {
  const html = renderAll(payload({ tls: FIXTURES.valid }))
  assert.ok(html.indexOf('id="domain-heading"') < html.indexOf('id="tls-heading"'))
  assert.ok(html.indexOf('id="tls-heading"') < html.indexOf('id="observations-heading"'))
  assert.ok(text(html).includes('The website itself was not contacted.'))
  const contacted = text(renderAll({ ...payload({ tls: FIXTURES.valid }), websiteContacted: true }))
  assert.ok(contacted.includes('The website’s server was contacted for the certificate check; no web page was requested.'))
})

test('existing sections stay intact next to the TLS section; no score or verdict anywhere', () => {
  for (const tls of [FIXTURES.valid, FIXTURES.expired, undefined]) {
    const t = text(renderAll(payload({ tls })))
    assert.ok(t.includes('Test indicator title') && t.includes('1 indicator found in the address structure') && t.includes('Backend summary note.'))
    assert.ok(t.includes('Domain registration') && t.includes('acme-shop.net') && t.includes('March 3, 2019') && t.includes('2,404 days'))
    assert.ok(t.includes('What the address contains') && t.includes('What was checked') && t.includes('Reputation Not implemented yet'))
    // "malicious" is excluded here: the existing Indicators intro says indicators are "not proof that a site is malicious".
    assert.ok(!/trust score|verdict|\b\d+\s*\/\s*100|safe to use/i.test(t))
  }
  const noTls = text(renderAll(payload({ tls: undefined })))
  assert.ok(!noTls.includes('SSL/TLS certificate Valid')) // older payloads without tlsIntelligence still render
})

test('expired and mismatched certificates add no indicator and do not change the summary', () => {
  for (const status of ['expired', 'hostname_mismatch', 'untrusted_chain', 'not_yet_valid']) {
    const t = text(renderAll(payload({ tls: FIXTURES[status] })))
    assert.ok(t.includes('1 indicator found in the address structure'), status)
    assert.equal((t.match(/Test indicator title/g) || []).length, 1, status)
  }
})

test('the new code makes no browser network requests', () => {
  for (const file of ['components/TlsCertificate.jsx', 'utils/tlsIntel.js', 'utils/coverage.js']) {
    const src = readFileSync(new URL(`../${file}`, import.meta.url), 'utf8')
    assert.ok(!/fetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|axios|import\s*\(/.test(src), file)
  }
})
