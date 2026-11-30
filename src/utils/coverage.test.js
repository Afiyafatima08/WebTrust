import { test } from 'node:test'
import assert from 'node:assert/strict'
import { naturalList, notPerformedLabel, performedLabel, summarizeCoverage } from './coverage.js'

const done = (id, label, outcome) => ({ id, label, ...(outcome && { outcome }) })
const not = (id, status, reason = 'r') => ({ id, label: id, status, reason })

test('naturalList', () => {
  assert.equal(naturalList([]), '')
  assert.equal(naturalList(['a']), 'a')
  assert.equal(naturalList(['a', 'b']), 'a and b')
  assert.equal(naturalList(['a', 'b', 'c']), 'a, b and c')
})

test('notice: natural capitalization and grammar, no mangled acronyms', () => {
  const all = summarizeCoverage({ performed: [done('url_structure', 'URL structure'), done('domain', 'Domain registration and age'), done('tls', 'Security certificate (SSL/TLS)')], notPerformed: [not('reputation', 'not_implemented')] })
  assert.equal(all.title, 'Completed checks: URL structure, domain registration and SSL/TLS certificate')
  assert.deepEqual(all.lines, [])
  assert.ok(!/sSL|dOMAIN|uRL/.test(all.title))
  assert.equal(summarizeCoverage({ performed: [done('url_structure', 'URL structure')], notPerformed: [] }).title, 'Completed check: URL structure')
  assert.equal(summarizeCoverage({ performed: [], notPerformed: [] }).title, 'No checks were completed')
})

test('notice: attempted-but-failed is separate from not-run', () => {
  const s = summarizeCoverage({
    performed: [done('url_structure', 'URL structure')],
    notPerformed: [not('domain', 'lookup_failed'), not('tls', 'unsupported'), not('reputation', 'not_implemented'), not('x', 'rate_limited')],
  })
  assert.deepEqual(s.lines, ['Attempted but not completed: domain registration and x.', 'Not run: SSL/TLS certificate.'])
  for (const status of ['unsupported', 'blocked', 'skipped']) assert.deepEqual(summarizeCoverage({ performed: [], notPerformed: [not('tls', status)] }).lines, ['Not run: SSL/TLS certificate.'])
  assert.deepEqual(summarizeCoverage({ performed: [], notPerformed: [not('tls', 'check_failed')] }).lines, ['Attempted but not completed: SSL/TLS certificate.'])
})

test('completed TLS outcomes are worded by result, not just "Checked"', () => {
  const expected = { valid: ['Completed: certificate valid', 'good'], expired: ['Completed: certificate expired', 'warn'], not_yet_valid: ['Completed: not yet valid', 'warn'],
    hostname_mismatch: ['Completed: name mismatch', 'warn'], untrusted_chain: ['Completed: not trusted', 'warn'], invalid_certificate: ['Completed: certificate invalid', 'warn'] }
  for (const [outcome, [text, tone]] of Object.entries(expected)) assert.deepEqual(performedLabel(done('tls', 'x', outcome)), { text, tone })
  assert.deepEqual(performedLabel(done('tls', 'x', 'something_new')), { text: 'Checked', tone: 'good' })
})

test('domain and URL-structure wording is unchanged', () => {
  assert.deepEqual(performedLabel(done('url_structure', 'URL structure')), { text: 'Checked', tone: 'good' })
  assert.deepEqual(performedLabel(done('domain', 'x', 'available')), { text: 'Checked', tone: 'good' })
  assert.deepEqual(performedLabel(done('domain', 'x', 'no_creation_date')), { text: 'Looked up, no usable date', tone: 'info' })
  assert.deepEqual(performedLabel(done('domain', 'x', 'not_found')), { text: 'Looked up, no record found', tone: 'info' })
})

test('not-run wording separates failed, unsupported, blocked, skipped and not implemented', () => {
  assert.equal(notPerformedLabel(not('tls', 'not_implemented')), 'Not implemented yet')
  assert.equal(notPerformedLabel(not('tls', 'check_failed', 'ignored')), 'Attempted, but failed')
  assert.equal(notPerformedLabel(not('tls', 'unsupported', 'Not supported for this address.')), 'Not supported for this address.')
  assert.equal(notPerformedLabel(not('tls', 'blocked', 'Not checked: the host resolves to a non-public address.')), 'Not checked: the host resolves to a non-public address.')
  assert.equal(notPerformedLabel(not('tls', 'skipped', 'This check is turned off on this server.')), 'This check is turned off on this server.')
  assert.equal(notPerformedLabel({ id: 'x', status: 'weird' }), 'Not run')
})

test('threat-intelligence outcomes and statuses are worded distinctly', () => {
  assert.deepEqual(performedLabel(done('threat_intelligence', 'x', 'report_found')), { text: 'Completed: report retrieved', tone: 'info' })
  assert.deepEqual(performedLabel(done('threat_intelligence', 'x', 'no_report')), { text: 'Completed: no report found', tone: 'info' })
  assert.deepEqual(performedLabel(done('threat_intelligence', 'x', 'something_new')), { text: 'Checked', tone: 'good' })
  assert.equal(notPerformedLabel(not('threat_intelligence', 'check_failed', 'ignored')), 'Attempted, but failed')
  assert.equal(notPerformedLabel({ id: 'threat_intelligence', status: 'not_configured' }), 'Not configured')
  assert.equal(notPerformedLabel({ id: 'threat_intelligence', status: 'quota_exceeded' }), 'Quota used up')
  assert.equal(notPerformedLabel(not('threat_intelligence', 'not_configured', 'Not configured on this server.')), 'Not configured on this server.')
  const s = summarizeCoverage({
    performed: [done('url_structure', 'URL structure'), done('threat_intelligence', 'Threat intelligence', 'report_found')],
    notPerformed: [not('tls', 'quota_exceeded'), not('domain', 'not_configured')],
  })
  assert.equal(s.title, 'Completed checks: URL structure and threat intelligence')
  assert.deepEqual(s.lines, ['Attempted but not completed: SSL/TLS certificate.', 'Not run: domain registration.'])
})
