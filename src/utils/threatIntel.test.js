import { test } from 'node:test'
import assert from 'node:assert/strict'
import { describeThreatIntel, formatUtcDateTime, redactIndicator } from './threatIntel.js'

const stats = (o = {}) => ({ malicious: 0, suspicious: 0, harmless: 60, undetected: 20, timeout: 0, other: {}, ...o })
const found = (o = {}) => ({ status: 'found', reason: null, queried: 'example.com', providerId: 'example.com', detections: 'none_reported', stats: stats(), totalResults: 80, reputation: 7,
  lastAnalysisDate: '2026-09-30T08:00:00.000Z', firstSubmissionDate: null, retrievedAt: '2026-10-02T12:00:00.000Z', fromCache: false, explanation: 'Report text.', ...o })
const top = (o = {}) => ({ status: 'report_found', reason: null, provider: { name: 'VirusTotal' }, domainReport: found(), urlReport: null,
  disclosure: { sharedWithProvider: ['example.com'], scanRequested: false, note: 'Backend privacy note.' }, checkedAt: '2026-10-02T12:00:00.000Z', explanation: 'Top text.', ...o })
const row = (r, label) => r.rows.find((x) => x.label === label)

test('formatUtcDateTime is deterministic UTC', () => {
  assert.equal(formatUtcDateTime('2026-09-30T08:00:00.000Z'), 'September 30, 2026, 08:00 UTC')
  assert.equal(formatUtcDateTime('2026-01-02T23:59:59.000Z'), 'January 2, 2026, 23:59 UTC')
  for (const bad of [null, undefined, '', 'garbage', 5]) assert.equal(formatUtcDateTime(bad), null)
})

test('redactIndicator hides credentials, query values and fragments', () => {
  assert.equal(redactIndicator('https://example.com/reset?token=SECRET&x=1'), 'https://example.com/reset?…')
  assert.equal(redactIndicator('https://user:hunter2@example.com/a'), 'https://example.com/a')
  assert.equal(redactIndicator('https://example.com/a#frag?x'), 'https://example.com/a#…')
  assert.equal(redactIndicator('example.com'), 'example.com')
  assert.equal(redactIndicator('x'.repeat(500)).length, 300)
  for (const bad of [null, undefined, '', 5, {}]) assert.equal(redactIndicator(bad), null)
})

test('found report: counts exactly as supplied, zero stays zero', () => {
  const v = describeThreatIntel(top())
  const r = v.reports[0]
  assert.equal(r.label, 'No detections reported')
  assert.equal(r.tone, 'neutral') // never "good": zero detections is not a safety statement
  assert.equal(row(r, 'Malicious').value, '0')
  assert.equal(row(r, 'Suspicious').value, '0')
  assert.equal(row(r, 'Harmless').value, '60')
  assert.equal(row(r, 'Undetected').value, '20')
  assert.equal(row(r, 'Results counted').value, '80')
  assert.equal(row(r, 'Community reputation (VirusTotal)').value, '7')
  assert.equal(row(r, 'Last analyzed').value, 'September 30, 2026, 08:00 UTC')
  assert.equal(row(r, 'First submitted'), undefined) // URL-only field
  assert.equal(row(r, 'Looked up').value, 'example.com')
  assert.equal(row(r, 'Data').value, 'Retrieved October 2, 2026, 12:00 UTC')
  assert.equal(r.showReputationNote, true)
})

test('positive detections are amber; unknown counts are neutral and never shown as numbers', () => {
  const pos = describeThreatIntel(top({ domainReport: found({ detections: 'reported', stats: stats({ malicious: 3, suspicious: 1 }) }) })).reports[0]
  assert.equal(pos.label, 'Detections reported')
  assert.equal(pos.tone, 'warn')
  assert.equal(row(pos, 'Malicious').value, '3')
  const unk = describeThreatIntel(top({ domainReport: found({ detections: 'unknown', stats: null, totalResults: null }) })).reports[0]
  assert.equal(unk.label, 'Counts not provided')
  assert.equal(unk.tone, 'neutral')
  assert.equal(row(unk, 'Detections').value, 'Not provided')
  for (const l of ['Malicious', 'Suspicious', 'Harmless', 'Undetected', 'Results counted']) assert.equal(row(unk, l), undefined, l)
})

test('null or invalid individual counts show "Not reported", never zero', () => {
  const r = describeThreatIntel(top({ domainReport: found({ detections: 'reported', stats: { malicious: 2, suspicious: null, harmless: '5', undetected: -1, timeout: null, other: {} }, totalResults: null }) })).reports[0]
  assert.equal(row(r, 'Malicious').value, '2')
  for (const l of ['Suspicious', 'Harmless', 'Undetected']) {
    assert.equal(row(r, l).value, 'Not reported', l)
    assert.equal(row(r, l).muted, true, l)
  }
  assert.equal(row(r, 'Results counted'), undefined)
})

test('reports without data have no count rows at all', () => {
  for (const status of ['not_found', 'unsupported', 'skipped', 'rate_limited', 'quota_exceeded', 'auth_failed', 'timeout', 'unavailable', 'malformed_response', 'error']) {
    const r = describeThreatIntel(top({ status: 'unavailable', domainReport: { status, reason: 'x', queried: 'example.com', stats: { malicious: 9 }, detections: 'reported', totalResults: 9, reputation: 5, explanation: 'E.' } })).reports[0]
    assert.equal(r.tone, 'neutral', status)
    for (const l of ['Malicious', 'Suspicious', 'Harmless', 'Undetected', 'Results counted', 'Detections', 'Community reputation (VirusTotal)']) assert.equal(row(r, l), undefined, `${status} ${l}`)
    assert.equal(r.showReputationNote, false)
  }
  assert.equal(describeThreatIntel(top({ domainReport: { status: 'weird' } })).reports[0].label, 'Unknown')
})

test('reputation can be negative; missing optional fields show placeholders', () => {
  const r = describeThreatIntel(top({ domainReport: found({ reputation: -12, lastAnalysisDate: null, retrievedAt: null }), urlReport: found({ queried: 'https://example.com/', reputation: null, firstSubmissionDate: null }) }))
  assert.equal(row(r.reports[0], 'Community reputation (VirusTotal)').value, '-12')
  assert.equal(row(r.reports[0], 'Last analyzed').value, 'Unavailable')
  assert.equal(row(r.reports[0], 'Data').value, 'Retrieved just now')
  assert.equal(row(r.reports[1], 'Community reputation (VirusTotal)'), undefined)
  assert.equal(row(r.reports[1], 'First submitted').value, 'Unavailable')
})

test('cache and sharing wording', () => {
  const cached = describeThreatIntel(top({ domainReport: found({ fromCache: true }), disclosure: { sharedWithProvider: [], scanRequested: false, note: 'N.' } }))
  assert.equal(row(cached.reports[0], 'Data').value, 'Saved copy, retrieved October 2, 2026, 12:00 UTC')
  assert.equal(cached.privacy.sharing, 'No new request was sent to VirusTotal for this check; saved results were used.')
  const none = describeThreatIntel({ status: 'not_configured', disclosure: { sharedWithProvider: [], scanRequested: false, note: 'N.' } })
  assert.equal(none.privacy.sharing, 'Nothing was sent to VirusTotal in this check.')
  const two = describeThreatIntel(top({ disclosure: { sharedWithProvider: ['example.com', 'https://example.com/a?t=SECRET'], scanRequested: false, note: 'N.' } }))
  assert.equal(two.privacy.sharing, 'Sent to VirusTotal in this check: example.com and https://example.com/a?….')
  assert.ok(!JSON.stringify(two).includes('SECRET'))
})

test('privacy note uses the backend text, with a safe fallback', () => {
  assert.equal(describeThreatIntel(top()).privacy.note, 'Backend privacy note.')
  const fb = describeThreatIntel(top({ disclosure: undefined })).privacy
  assert.match(fb.note, /shares it with VirusTotal/)
  assert.match(fb.note, /does not request a scan/)
  assert.match(fb.intro, /third-party/)
  assert.match(fb.intro, /zero reported detections does not prove a site is safe/)
  assert.match(describeThreatIntel(top({ disclosure: { sharedWithProvider: [], scanRequested: true, note: 'N.' } })).privacy.note, /A scan was requested/)
})

test('overall statuses map to distinct, neutral wording', () => {
  const tones = { report_found: 'info', no_report: 'neutral', not_configured: 'neutral', disabled: 'neutral', unsupported: 'neutral', rate_limited: 'neutral', quota_exceeded: 'neutral',
    auth_failed: 'neutral', timeout: 'neutral', unavailable: 'neutral', error: 'neutral' }
  const heads = new Set()
  for (const [status, tone] of Object.entries(tones)) {
    const v = describeThreatIntel({ status, domainReport: null, urlReport: null })
    assert.equal(v.key, status)
    assert.equal(v.tone, tone, status)
    assert.equal(v.reports.length, 0)
    heads.add(v.headline)
  }
  assert.ok(heads.size >= 10) // unavailable and error may share nothing important; all others differ
  assert.equal(describeThreatIntel({ status: 'something_new' }).key, 'unknown')
  assert.match(describeThreatIntel(top({ reason: 'partial_lookup_failure' })).explanation, /One of the two lookups did not complete/)
  for (const bad of [null, undefined, [], 'x', 5]) assert.equal(describeThreatIntel(bad), null)
})

test('a missing key does not look like a result', () => {
  const v = describeThreatIntel({ status: 'not_configured', reason: 'missing_api_key', domainReport: null, urlReport: null, explanation: 'Not configured.' })
  assert.equal(v.tone, 'neutral')
  assert.equal(v.reports.length, 0)
  assert.doesNotMatch(v.headline, /no report|clean|zero|safe/i)
})
