import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

// Renders the real components to HTML: no browser, no network, no new dependencies.
let vite, ThreatIntelligence, AnalysisResults
before(async () => {
  vite = await createServer({ root: fileURLToPath(new URL('../..', import.meta.url)), server: { middlewareMode: true }, appType: 'custom', logLevel: 'error' })
  ThreatIntelligence = (await vite.ssrLoadModule('/src/components/ThreatIntelligence.jsx')).default
  AnalysisResults = (await vite.ssrLoadModule('/src/components/AnalysisResults.jsx')).default
})
after(() => vite.close())

const text = (html) => html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')
const renderThreat = (data) => renderToStaticMarkup(React.createElement(ThreatIntelligence, { data }))
const renderAll = (data) => renderToStaticMarkup(React.createElement(AnalysisResults, { data, onReset() {} }))

// Payloads shaped exactly like the backend's threatIntelligence results.
const stats = (o = {}) => ({ malicious: 0, suspicious: 0, harmless: 60, undetected: 20, timeout: 0, other: {}, ...o })
const rep = (o = {}) => ({ status: 'found', reason: null, queried: 'acme-shop.net', providerId: 'acme-shop.net', detections: 'none_reported', stats: stats(), totalResults: 80, reputation: 7,
  lastAnalysisDate: '2026-09-30T08:00:00.000Z', firstSubmissionDate: null, retrievedAt: '2026-10-02T12:00:00.000Z', fromCache: false, explanation: 'Domain report explanation.', ...o })
const urlRep = (o = {}) => rep({ queried: 'https://shop.acme-shop.net/login', providerId: 'ab'.repeat(32), reputation: -2, firstSubmissionDate: '2025-03-04T00:00:00.000Z',
  lastAnalysisDate: '2026-10-01T09:30:00.000Z', explanation: 'URL report explanation.', ...o })
const none = (kind, o = {}) => ({ ...rep({ status: 'not_found', detections: null, stats: null, totalResults: null, reputation: null, lastAnalysisDate: null, explanation: `${kind} not found explanation.` }), ...o })
const NOTE = 'Backend privacy note: querying shares the indicator with VirusTotal and no scan is requested.'
const T = (o = {}) => ({ status: 'report_found', reason: null, provider: { name: 'VirusTotal', apiVersion: 'v3', website: 'https://www.virustotal.com' }, domainReport: rep(), urlReport: urlRep(),
  disclosure: { sharedWithProvider: ['acme-shop.net', 'https://shop.acme-shop.net/login'], scanRequested: false, note: NOTE }, checkedAt: '2026-10-02T12:00:00.000Z', explanation: 'Top-level explanation.', ...o })
const empty = (status, over = {}) => T({ status, domainReport: null, urlReport: null, disclosure: { sharedWithProvider: [], scanRequested: false, note: NOTE }, explanation: `${status} explanation.`, ...over })

function payload({ threat, coverage } = {}) {
  return {
    submittedUrl: 'https://shop.acme-shop.net/login', normalizedUrl: 'https://shop.acme-shop.net/login', analyzedAt: '2026-10-02T12:00:00.000Z', websiteContacted: false, pageContentFetched: false,
    observations: [{ id: 'hostname', label: 'Host', value: 'shop.acme-shop.net' }],
    indicators: [{ id: 'ip_host', severity: 'medium', title: 'Test indicator title', whatWasFound: 'found', whyItMatters: 'why', whatToDo: 'do', evidence: [] }],
    domainIntelligence: { status: 'available', reason: null, registrableDomain: 'acme-shop.net', creationDate: '2019-03-03T10:00:00.000Z', ageDays: 2404, recentlyRegistered: false, registry: 'rdap.registry.test', checkedAt: '2026-10-02T12:00:00.000Z', explanation: 'Domain registration explanation.' },
    tlsIntelligence: { status: 'valid', reason: null, hostname: 'shop.acme-shop.net', port: 443, connectionAttempted: true, connectionEstablished: true, chainVerified: true, hostnameMatches: true, protocol: 'TLSv1.3',
      certificate: { issuer: { commonName: 'Example CA' }, validFrom: '2025-11-01T00:00:00.000Z', validTo: '2026-12-01T23:59:59.000Z', daysUntilExpiration: 60, expirationStatus: 'valid', names: [] }, checkedAt: '2026-10-02T12:00:00.000Z', explanation: 'TLS explanation.' },
    threatIntelligence: threat,
    summary: { indicatorsFound: 1, bySeverity: { high: 0, medium: 1, low: 0, info: 0 }, note: 'Backend summary note.' },
    coverage: coverage ?? { performed: [{ id: 'url_structure', label: 'URL structure' }], notPerformed: [{ id: 'reputation', label: 'Reputation', status: 'not_implemented', reason: 'x' }] },
  }
}
const FORBIDDEN = /trust score|verdict|\b\d+\s*\/\s*100|safe to use|\bis safe\b|malicious site|dangerous|\bunsafe\b|guarantee/i

test('domain and URL reports are separate panels with their own numbers', () => {
  const html = renderThreat(T({ domainReport: rep({ stats: stats({ harmless: 61 }), totalResults: 81 }), urlReport: urlRep({ detections: 'reported', stats: stats({ malicious: 3, suspicious: 1, harmless: 50, undetected: 20 }), totalResults: 74 }) }))
  const t = text(html)
  assert.ok(t.includes('Threat intelligence'))
  const dom = t.slice(t.indexOf('Domain report'), t.indexOf('URL report'))
  const url = t.slice(t.indexOf('URL report'))
  assert.ok(dom.includes('No detections reported') && dom.includes('Malicious 0') && dom.includes('Harmless 61') && dom.includes('Results counted 81') && dom.includes('Looked up acme-shop.net'))
  assert.ok(url.includes('Detections reported') && url.includes('Malicious 3') && url.includes('Suspicious 1') && url.includes('Harmless 50') && url.includes('Results counted 74'))
  assert.ok(url.includes('First submitted March 4, 2025') && !dom.includes('First submitted'))
  assert.ok(!dom.includes('Malicious 3') && !url.includes('Harmless 61'))
  assert.ok(html.includes('<h3 id="threat-domain-heading"') && html.includes('<h3 id="threat-url-heading"') && html.includes('<h2 id="threat-heading"'))
  assert.ok(html.includes('About the registrable domain as a whole') && html.includes('About this exact address only'))
  assert.ok(html.includes('rounded-2xl border border-white/10 bg-plum-900/60') && html.includes('sm:grid-cols-2') && html.includes('break-words'))
})

test('zero detections, positive detections, unknown counts and no report are four different displays', () => {
  const display = (domainReport) => text(renderThreat(T({ domainReport, urlReport: null })))
  const zero = display(rep())
  const positive = display(rep({ detections: 'reported', stats: stats({ malicious: 2 }) }))
  const unknown = display(rep({ detections: 'unknown', stats: null, totalResults: null }))
  const noReport = display(none('domain'))
  assert.ok(zero.includes('No detections reported') && zero.includes('Detections None reported') && zero.includes('Malicious 0'))
  assert.ok(positive.includes('Detections reported') && positive.includes('Malicious 2'))
  assert.ok(unknown.includes('Counts not provided') && unknown.includes('Detections Not provided') && !unknown.includes('Malicious'))
  assert.ok(noReport.includes('No report') && !noReport.includes('Malicious') && !noReport.includes('Detections'))
  assert.ok(!/Malicious|Harmless|Results counted|\b0\b/.test(noReport.replace(/September|October|\d{4}|\d{2}:\d{2}|\d{1,2},/g, '')))
  assert.equal(new Set([zero, positive, unknown, noReport]).size, 4)
})

test('null and missing counts are never shown as zero', () => {
  const t = text(renderThreat(T({ urlReport: null, domainReport: rep({ detections: 'reported', stats: { malicious: 2, suspicious: null, harmless: null, undetected: 'x', timeout: null, other: {} }, totalResults: null, reputation: null, lastAnalysisDate: null, retrievedAt: null }) })))
  assert.ok(t.includes('Malicious 2') && t.includes('Suspicious Not reported') && t.includes('Harmless Not reported') && t.includes('Undetected Not reported'))
  assert.ok(!t.includes('Results counted') && !t.includes('Community reputation'))
  assert.ok(t.includes('Last analyzed Unavailable') && t.includes('Data Retrieved just now'))
  assert.ok(!/Suspicious 0|Harmless 0|Undetected 0/.test(t))
  assert.ok(!/NaN|undefined|null|\[object/.test(t))
})

test('community reputation is labelled as a provider value, not a trust score', () => {
  const t = text(renderThreat(T({ domainReport: rep({ reputation: 7 }), urlReport: urlRep({ reputation: -2 }) })))
  assert.ok(t.includes('Community reputation (VirusTotal) 7') && t.includes('Community reputation (VirusTotal) -2'))
  assert.ok(t.includes('It is not a WebTrust AI score'))
  const without = text(renderThreat(T({ domainReport: rep({ reputation: null }), urlReport: null })))
  assert.ok(!without.includes('Community reputation') && !without.includes('not a WebTrust AI score'))
})

test('timestamps and cache wording', () => {
  const t = text(renderThreat(T({ domainReport: rep({ fromCache: true }), urlReport: urlRep(), disclosure: { sharedWithProvider: ['https://shop.acme-shop.net/login'], scanRequested: false, note: NOTE } })))
  assert.ok(t.includes('Last analyzed September 30, 2026, 08:00 UTC') && t.includes('Last analyzed October 1, 2026, 09:30 UTC'))
  assert.ok(t.includes('Data Saved copy, retrieved October 2, 2026, 12:00 UTC') && t.includes('Data Retrieved October 2, 2026, 12:00 UTC'))
  const allCached = text(renderThreat(T({ domainReport: rep({ fromCache: true }), urlReport: null, disclosure: { sharedWithProvider: [], scanRequested: false, note: NOTE } })))
  assert.ok(allCached.includes('No new request was sent to VirusTotal for this check; saved results were used.'))
})

test('missing API key and disabled integration look like "not set up", never like a result', () => {
  for (const [status, headline] of [['not_configured', 'Threat intelligence is not set up on this server'], ['disabled', 'Threat intelligence is turned off on this server']]) {
    const html = renderThreat(empty(status))
    const t = text(html)
    assert.ok(t.includes(headline), status)
    assert.ok(t.includes(`${status} explanation.`))
    assert.ok(t.includes('Nothing was sent to VirusTotal in this check.'))
    assert.ok(!html.includes('<h3') && !/Malicious|Harmless|Detections|No report|Domain report/.test(t), status)
    assert.ok(html.includes('border-white/20') && !html.includes('border-amberx') && !html.includes('border-aqua') && !html.includes('border-mint'), status)
  }
})

test('every overall status renders its own headline and the backend explanation', () => {
  const heads = { report_found: 'VirusTotal has an existing report', no_report: 'VirusTotal has no existing report', not_configured: 'Threat intelligence is not set up on this server',
    disabled: 'Threat intelligence is turned off on this server', unsupported: 'No threat lookup applies to this address', rate_limited: 'The lookup limit was reached',
    quota_exceeded: 'The provider’s request quota is used up', auth_failed: 'The provider did not accept this server’s access', timeout: 'The provider did not answer in time',
    unavailable: 'The lookup could not be completed', error: 'The threat check could not be completed' }
  for (const [status, headline] of Object.entries(heads)) {
    const html = renderThreat(status === 'report_found' ? T() : empty(status))
    const t = text(html)
    assert.ok(t.includes(headline), status)
    assert.ok(t.includes(status === 'report_found' ? 'Top-level explanation.' : `${status} explanation.`), status)
    assert.ok(!/red-\d/.test(html), status)
    for (const bad of ['undefined', 'null', 'NaN', '[object']) assert.ok(!t.includes(bad), `${status} leaked ${bad}`)
  }
  assert.ok(text(renderThreat(empty('something_new'))).includes('The result could not be interpreted'))
})

test('failure statuses stay neutral and show no counts', () => {
  for (const status of ['rate_limited', 'quota_exceeded', 'auth_failed', 'timeout', 'unavailable']) {
    const html = renderThreat(empty(status, { domainReport: rep({ status, detections: null, stats: null, totalResults: null, reputation: null, lastAnalysisDate: null, retrievedAt: null, explanation: `domain ${status}.` }),
      urlReport: rep({ status, queried: 'https://shop.acme-shop.net/login', detections: null, stats: null, totalResults: null, reputation: null, lastAnalysisDate: null, retrievedAt: null, explanation: `url ${status}.` }) }))
    const t = text(html)
    assert.ok(t.includes(`domain ${status}.`) && t.includes(`url ${status}.`), status)
    assert.ok(!/Malicious|Suspicious|Harmless|Undetected|Results counted|Detections/.test(t), status)
    assert.ok(!html.includes('border-amberx') && !html.includes('border-mint'), status)
  }
})

test('unsupported, skipped, malformed and error reports', () => {
  const t = text(renderThreat(T({
    domainReport: rep({ status: 'unsupported', reason: 'ip_host', queried: null, detections: null, stats: null, totalResults: null, reputation: null, lastAnalysisDate: null, retrievedAt: null, explanation: 'Domain lookups need a domain name.' }),
    urlReport: rep({ status: 'skipped', reason: 'contains_query_string', queried: null, detections: null, stats: null, totalResults: null, reputation: null, lastAnalysisDate: null, retrievedAt: null, explanation: 'Query string was not sent.' }),
  })))
  assert.ok(t.includes('Not applicable') && t.includes('Domain lookups need a domain name.') && t.includes('Not sent') && t.includes('Query string was not sent.'))
  assert.ok(!t.includes('Looked up'))
  for (const status of ['malformed_response', 'error']) {
    const u = text(renderThreat(T({ urlReport: null, domainReport: rep({ status, detections: null, stats: null, totalResults: null, reputation: null, explanation: 'E.' }) })))
    assert.ok(u.includes(status === 'malformed_response' ? 'Unreadable' : 'Unavailable'))
    assert.ok(!u.includes('Malicious'))
  }
})

test('privacy and limitations note: third party, sharing, no scan, zero does not prove safety', () => {
  const t = text(renderThreat(T()))
  assert.ok(t.includes('VirusTotal is a third-party service'))
  assert.ok(t.includes('zero reported detections does not prove a site is safe'))
  assert.ok(t.includes('can include mistakes'))
  assert.ok(t.includes('Sent to VirusTotal in this check: acme-shop.net and https://shop.acme-shop.net/login.'))
  assert.ok(t.includes(NOTE))
  assert.ok(text(renderThreat(T({ disclosure: undefined }))).includes('does not request a scan'))
})

test('nothing sensitive is rendered: query values, credentials, keys, raw errors, extra fields', () => {
  const secret = 'SECRETTOKEN123'
  const html = renderThreat(T({
    apiKey: 'VT-KEY-9999', rawError: 'Error: connect ECONNRESET at /srv/app.js:10', stack: 'at secretFn (/srv/x.js:1)',
    domainReport: { ...rep(), apiKey: 'VT-KEY-9999', error: { code: 'WrongCredentialsError', message: 'bad key VT-KEY-9999' }, links: { self: 'http://10.0.0.1/' } },
    urlReport: urlRep({ queried: `https://user:hunter2@shop.acme-shop.net/reset?token=${secret}#frag` }),
    disclosure: { sharedWithProvider: [`https://shop.acme-shop.net/reset?token=${secret}`, 'https://user:hunter2@acme-shop.net/'], scanRequested: false, note: NOTE },
  }))
  const t = text(html)
  for (const needle of [secret, 'hunter2', 'VT-KEY', 'ECONNRESET', '/srv/', 'WrongCredentialsError', '10.0.0.1', 'secretFn']) assert.ok(!html.includes(needle), needle)
  assert.ok(t.includes('Looked up https://shop.acme-shop.net/reset?…') && !html.includes('#frag')) // the fragment goes with the query
})

test('no score, verdict or safety guarantee in any state', () => {
  const states = [T(), empty('not_configured'), empty('no_report', { domainReport: none('domain'), urlReport: none('url') }), empty('rate_limited'),
    T({ domainReport: rep({ detections: 'reported', stats: stats({ malicious: 5 }) }) })]
  for (const s of states) {
    const html = renderThreat(s)
    const t = text(html).replace('is not a WebTrust AI score', '').replace('does not prove a site is safe', '')
    assert.ok(!FORBIDDEN.test(t), t.slice(0, 200))
    assert.ok(!/\b\d+\s*%/.test(t))
    assert.ok(!/red-\d/.test(html))
  }
})

test('garbage payloads never crash or invent data', () => {
  for (const bad of [undefined, null, [], 'x', 5]) assert.equal(renderThreat(bad), '')
  const t = text(renderThreat({ status: 'report_found', domainReport: 'nope', urlReport: [], disclosure: { sharedWithProvider: 'x', note: 5 } }))
  assert.ok(t.includes('VirusTotal has an existing report') && !t.includes('Domain report') && !t.includes('URL report'))
  const weird = text(renderThreat(T({ domainReport: { status: 'found', stats: 'lots', detections: 'banana', reputation: 'good', lastAnalysisDate: 'yesterday' }, urlReport: { status: 'weird' } })))
  assert.ok(weird.includes('Counts not provided') && weird.includes('Unknown') && !/Malicious|NaN|undefined/.test(weird))
})

test('placement: after Domain registration and SSL/TLS, before the address details; other sections intact', () => {
  const html = renderAll(payload({ threat: T() }))
  const at = (id) => html.indexOf(`id="${id}"`)
  assert.ok(at('domain-heading') < at('tls-heading') && at('tls-heading') < at('threat-heading') && at('threat-heading') < at('observations-heading'))
  const t = text(html)
  assert.ok(t.includes('Test indicator title') && t.includes('1 indicator found in the address structure') && t.includes('Backend summary note.'))
  assert.ok(t.includes('Domain registration explanation.') && t.includes('March 3, 2019') && t.includes('2,404 days'))
  assert.ok(t.includes('TLS explanation.') && t.includes('Example CA') && t.includes('Days until expiration 60 days'))
  assert.ok(t.includes('What the address contains') && t.includes('What was checked') && t.includes('The website itself was not contacted.'))
  const old = text(renderAll(payload({ threat: undefined })))
  assert.ok(!old.includes('Threat intelligence') || !old.includes('Domain report')) // older payloads render without the section
  assert.ok(old.includes('Domain registration explanation.') && old.includes('TLS explanation.'))
})

test('detections never create indicators or change the summary', () => {
  for (const threat of [T(), T({ domainReport: rep({ detections: 'reported', stats: stats({ malicious: 9 }) }) }), empty('error')]) {
    const t = text(renderAll(payload({ threat })))
    assert.ok(t.includes('1 indicator found in the address structure'))
    assert.equal((t.match(/Test indicator title/g) || []).length, 1)
  }
})

test('coverage list and top notice reflect the real threat-intelligence outcome', () => {
  const cov = (performed, notPerformed) => ({ performed: [{ id: 'url_structure', label: 'URL structure' }, ...performed], notPerformed: [...notPerformed, { id: 'reputation', label: 'Reputation', status: 'not_implemented', reason: 'x' }] })
  const row = (extra) => ({ id: 'threat_intelligence', label: 'Threat intelligence', ...extra })
  const run = (c, threat = T()) => text(renderAll(payload({ threat, coverage: c })))

  const found = run(cov([row({ outcome: 'report_found' })], []))
  assert.ok(found.includes('Threat intelligence Completed: report retrieved'))
  assert.ok(found.includes('Completed checks: URL structure and threat intelligence'))
  const noReport = run(cov([row({ outcome: 'no_report' })], []), empty('no_report'))
  assert.ok(noReport.includes('Threat intelligence Completed: no report found'))
  assert.ok(!noReport.includes('Completed: report retrieved'))

  const cases = [
    ['check_failed', 'The lookup failed this time. Try again later.', 'Attempted, but failed', 'Attempted but not completed: threat intelligence.'],
    ['rate_limited', 'The provider is limiting requests. Try again later.', 'The provider is limiting requests. Try again later.', 'Attempted but not completed: threat intelligence.'],
    ['quota_exceeded', 'The provider’s request quota has been used up. Try again later.', 'The provider’s request quota has been used up. Try again later.', 'Attempted but not completed: threat intelligence.'],
    ['not_configured', 'Not configured on this server.', 'Not configured on this server.', 'Not run: threat intelligence.'],
    ['skipped', 'This check is turned off on this server.', 'This check is turned off on this server.', 'Not run: threat intelligence.'],
    ['unsupported', 'Not supported for this address.', 'Not supported for this address.', 'Not run: threat intelligence.'],
  ]
  for (const [status, reason, shown, noticeLine] of cases) {
    const t = run(cov([], [row({ status, reason })]), empty('error'))
    assert.ok(t.includes(`Threat intelligence ${shown}`), status)
    assert.ok(t.includes(noticeLine), status)
    assert.ok(t.includes('Completed check: URL structure'), status)
    assert.ok(!t.includes('Threat intelligence Completed'), `${status} must not look completed`)
    assert.ok(t.includes('Reputation Not implemented yet'))
  }
  const missingReason = run(cov([], [row({ status: 'not_configured' })]), empty('not_configured'))
  assert.ok(missingReason.includes('Threat intelligence Not configured'))
  assert.ok(found.includes('nothing here says whether the site is safe'))
})

test('the new code makes no browser network requests', () => {
  for (const file of ['components/ThreatIntelligence.jsx', 'utils/threatIntel.js', 'utils/coverage.js']) {
    const src = readFileSync(new URL(`../${file}`, import.meta.url), 'utf8')
    assert.ok(!/fetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|axios|import\s*\(/.test(src), file)
  }
})
