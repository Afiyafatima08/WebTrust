import { test } from 'node:test'
import assert from 'node:assert/strict'
import { describeTlsIntel, formatDays, formatIssuer } from './tlsIntel.js'

const cert = { issuer: { commonName: 'Example CA', organization: 'Example Org', country: 'US' }, validFrom: '2025-11-01T00:00:00.000Z',
  validTo: '2026-12-01T23:59:59.000Z', daysUntilExpiration: 60, expirationStatus: 'valid', names: ['a.example.com'] }
const valid = { status: 'valid', reason: null, hostname: 'a.example.com', port: 443, connectionAttempted: true, connectionEstablished: true, chainVerified: true,
  hostnameMatches: true, protocol: 'TLSv1.3', certificate: cert, checkedAt: '2026-10-02T12:00:00.000Z', explanation: 'Backend text.' }
const row = (v, label) => v.rows.find((r) => r.label === label)

test('formatIssuer', () => {
  assert.equal(formatIssuer(cert.issuer), 'Example CA · Example Org · US')
  assert.equal(formatIssuer({ organization: 'Only Org' }), 'Only Org')
  for (const bad of [null, undefined, {}, { commonName: '  ' }, 'x', 5]) assert.equal(formatIssuer(bad), null, String(bad))
})

test('formatDays', () => {
  assert.equal(formatDays({ daysUntilExpiration: 60, expirationStatus: 'valid' }), '60 days')
  assert.equal(formatDays({ daysUntilExpiration: 1, expirationStatus: 'valid' }), '1 day')
  assert.equal(formatDays({ daysUntilExpiration: 0, expirationStatus: 'valid' }), 'Expires today (UTC)')
  assert.equal(formatDays({ daysUntilExpiration: 34058, expirationStatus: 'valid' }), '34,058 days')
  assert.equal(formatDays({ daysUntilExpiration: -3, expirationStatus: 'expired' }), 'Expired 3 days ago')
  assert.equal(formatDays({ daysUntilExpiration: -1, expirationStatus: 'expired' }), 'Expired 1 day ago')
  assert.equal(formatDays({ daysUntilExpiration: 0, expirationStatus: 'expired' }), 'Expired today')
  assert.equal(formatDays({ daysUntilExpiration: 40, expirationStatus: 'not_yet_valid' }), '40 days')
  for (const bad of [null, undefined, {}, { daysUntilExpiration: null }, { daysUntilExpiration: 1.5 }, { daysUntilExpiration: '5' }, { daysUntilExpiration: -2, expirationStatus: 'valid' }])
    assert.equal(formatDays(bad), null, JSON.stringify(bad))
})

test('valid certificate: values come from the response', () => {
  const v = describeTlsIntel(valid)
  assert.equal(v.key, 'valid')
  assert.equal(v.tone, 'good')
  assert.equal(row(v, 'Connection established').value, 'Yes')
  assert.equal(row(v, 'Certificate chain verified').value, 'Yes')
  assert.equal(row(v, 'Matches host name').value, 'Yes')
  assert.equal(row(v, 'Issuer').value, 'Example CA · Example Org · US')
  assert.equal(row(v, 'Valid from').value, 'November 1, 2025')
  assert.equal(row(v, 'Expires').value, 'December 1, 2026')
  assert.equal(row(v, 'Days until expiration').value, '60 days')
  assert.equal(row(v, 'TLS version').value, 'TLSv1.3')
  assert.equal(row(v, 'Host checked').value, 'a.example.com (port 443)')
  assert.equal(row(v, 'Certificate covers').value, 'a.example.com')
  assert.equal(v.explanation, 'Backend text.')
})

test('every backend status has its own label, headline and a sensible tone', () => {
  const expected = {
    valid: 'good', expired: 'warn', not_yet_valid: 'warn', hostname_mismatch: 'warn', untrusted_chain: 'warn', invalid_certificate: 'warn',
    unsupported: 'neutral', blocked_destination: 'neutral', dns_failure: 'neutral', connection_failed: 'neutral', timeout: 'neutral', skipped: 'neutral', error: 'neutral',
  }
  const headlines = new Set()
  for (const [status, tone] of Object.entries(expected)) {
    const v = describeTlsIntel({ ...valid, status })
    assert.equal(v.key, status)
    assert.equal(v.tone, tone, status)
    assert.ok(v.label && v.headline, status)
    headlines.add(v.headline)
  }
  assert.equal(headlines.size, 13) // no two statuses share wording
  const unknown = describeTlsIntel({ ...valid, status: 'something_new' })
  assert.equal(unknown.key, 'unknown')
  assert.equal(unknown.tone, 'neutral')
})

test('missing details show placeholders, never invented values', () => {
  const v = describeTlsIntel({ status: 'valid', certificate: { issuer: null, validFrom: null, validTo: null, daysUntilExpiration: null, expirationStatus: 'unknown', names: [] } })
  for (const label of ['Issuer', 'Valid from', 'Expires', 'Days until expiration', 'TLS version', 'Checked at']) {
    assert.equal(row(v, label).value, 'Unavailable', label)
    assert.equal(row(v, label).muted, true, label)
  }
  assert.equal(row(v, 'Host checked').value, 'Not applicable')
  assert.equal(row(v, 'Certificate covers'), undefined)
  assert.equal(row(v, 'Connection established').value, 'Not attempted') // nothing says a connection was tried
  const tried = describeTlsIntel({ status: 'timeout', connectionAttempted: true, connectionEstablished: null })
  assert.equal(row(tried, 'Connection established').value, 'Not determined')
  const failed = describeTlsIntel({ status: 'connection_failed', connectionAttempted: true, connectionEstablished: false })
  assert.equal(row(failed, 'Connection established').value, 'No')
})

test('garbage inside the payload is ignored', () => {
  const v = describeTlsIntel({ ...valid, certificate: { issuer: 5, validFrom: 'garbage', validTo: 7, daysUntilExpiration: 'x', names: 'nope' }, checkedAt: 'garbage', protocol: 5, hostname: 5 })
  for (const label of ['Issuer', 'Valid from', 'Expires', 'Days until expiration', 'TLS version', 'Checked at']) assert.equal(row(v, label).value, 'Unavailable', label)
  assert.equal(row(v, 'Host checked').value, 'Not applicable')
  for (const bad of [null, undefined, [], 'x', 5]) assert.equal(describeTlsIntel(bad), null)
})

test('the grid never ends with an empty cell', () => {
  const withNames = describeTlsIntel(valid) // 11 rows
  assert.equal(withNames.rows.length % 2, 1)
  assert.equal(withNames.rows.at(-1).wide, true)
  const without = describeTlsIntel({ ...valid, certificate: null }) // 10 rows
  assert.equal(without.rows.length % 2, 0)
  assert.equal(without.rows.some((r) => r.wide), false)
})
