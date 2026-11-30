import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

// Renders the real component to HTML (no browser, no network, no new dependencies).
let vite, AnalysisResults
before(async () => {
  vite = await createServer({
    root: fileURLToPath(new URL('../..', import.meta.url)),
    server: { middlewareMode: true }, appType: 'custom', logLevel: 'error',
  })
  AnalysisResults = (await vite.ssrLoadModule('/src/components/AnalysisResults.jsx')).default
})
after(() => vite.close())

const domain = (over) => ({
  status: 'available', reason: null, registrableDomain: 'acme-shop.net', creationDate: '2019-03-03T10:00:00.000Z', ageDays: 2404,
  recentlyRegistered: false, registry: 'rdap.registry.test', checkedAt: '2026-10-02T12:00:00.000Z', explanation: 'Explanation from the backend.', ...over,
})
const nullFields = { creationDate: null, ageDays: null, recentlyRegistered: null }
const NOT_IMPL = ['tls', 'reputation', 'threat_intelligence', 'website_signals'].map((id) => ({ id, label: id.toUpperCase(), status: 'not_implemented', reason: 'This check is not available yet.' }))
const DOMAIN_LABEL = 'Domain registration and age'

function payload({ di, performedDomain, notPerformedDomain, indicators } = {}) {
  const inds = indicators ?? [{ id: 'ip_host', severity: 'medium', title: 'Test indicator title', whatWasFound: 'found', whyItMatters: 'why', whatToDo: 'do', evidence: [] }]
  return {
    submittedUrl: 'https://shop.acme-shop.net/', normalizedUrl: 'https://shop.acme-shop.net/', analyzedAt: '2026-10-02T12:00:00.000Z', websiteContacted: false,
    observations: [{ id: 'hostname', label: 'Host', value: 'shop.acme-shop.net' }],
    indicators: inds,
    domainIntelligence: di,
    summary: { indicatorsFound: inds.length, bySeverity: { high: 0, medium: inds.length, low: 0, info: 0 }, note: 'Backend summary note.' },
    coverage: {
      performed: [{ id: 'url_structure', label: 'URL structure' }, ...(performedDomain ? [{ id: 'domain', label: DOMAIN_LABEL, outcome: performedDomain }] : [])],
      notPerformed: [...(notPerformedDomain ? [{ id: 'domain', label: DOMAIN_LABEL, ...notPerformedDomain }] : []), ...NOT_IMPL],
    },
  }
}
const render = (data) => renderToStaticMarkup(React.createElement(AnalysisResults, { data, onReset() {} }))
const text = (html) => html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')

test('available: shows values from the response, nothing hardcoded', () => {
  const t = text(render(payload({ di: domain(), performedDomain: 'available' })))
  for (const s of ['Domain registration', 'acme-shop.net', 'March 3, 2019', '2,404 days (about 6 years and 214 days)', 'rdap.registry.test', 'Explanation from the backend.', 'Available'])
    assert.ok(t.includes(s), s)
  assert.ok(!t.includes('example.com'))
  assert.ok(t.includes('Completed checks: URL structure and domain registration'))
  assert.ok(t.includes('Checked')) // coverage row
})

test('a different response renders different values', () => {
  const t = text(render(payload({ di: domain({ registrableDomain: 'other-site.org', creationDate: '2024-12-31T23:00:00.000Z', ageDays: 276 }), performedDomain: 'available' })))
  assert.ok(t.includes('other-site.org') && t.includes('December 31, 2024') && t.includes('276 days'))
  assert.ok(!t.includes('acme-shop.net registered') && !t.includes('March 3, 2019'))
})

test('no_creation_date: succeeded but no usable date; coverage says so', () => {
  const t = text(render(payload({ di: domain({ status: 'no_creation_date', reason: 'no_creation_date', ...nullFields }), performedDomain: 'no_creation_date' })))
  assert.ok(t.includes('Lookup succeeded, but no usable registration date was available'))
  assert.ok(t.includes('Looked up, no usable date'))
  assert.ok(!t.includes('March 3, 2019') && !/\d+ days/.test(t))
  assert.ok(t.includes('Unavailable')) // date and age rows
})

test('not_found', () => {
  const t = text(render(payload({ di: domain({ status: 'not_found', reason: 'not_found', ...nullFields }), performedDomain: 'not_found' })))
  assert.ok(t.includes('The registry returned no record for this domain'))
  assert.ok(t.includes('Looked up, no record found'))
  assert.ok(!/\d+ days/.test(t))
})

test('unsupported (no registrable domain)', () => {
  const t = text(render(payload({ di: domain({ status: 'unsupported', reason: 'ip_host', registrableDomain: null, registry: null, ...nullFields }), notPerformedDomain: { status: 'unsupported', reason: 'Not supported for this address.' } })))
  assert.ok(t.includes('This lookup does not apply to this address'))
  assert.ok(t.includes('Not determined') && t.includes('Not contacted'))
  assert.ok(t.includes('Not supported for this address.'))
  assert.ok(t.includes('Completed check: URL structure') && t.includes('Not run: domain registration.'))
})

test('rate_limited', () => {
  const t = text(render(payload({ di: domain({ status: 'rate_limited', reason: 'rate_limited', ...nullFields }), notPerformedDomain: { status: 'rate_limited', reason: 'The registry is limiting requests. Try again later.' } })))
  assert.ok(t.includes('The registry is temporarily limiting requests'))
  assert.ok(t.includes('The registry is limiting requests. Try again later.'))
  assert.ok(!/\d+ days/.test(t))
})

test('unavailable', () => {
  const t = text(render(payload({ di: domain({ status: 'unavailable', reason: 'timeout', ...nullFields }), notPerformedDomain: { status: 'lookup_failed', reason: 'The lookup failed this time. Try again later.' } })))
  assert.ok(t.includes('The lookup could not be completed'))
  assert.ok(t.includes('The lookup failed this time. Try again later.'))
  assert.ok(t.includes('Completed check: URL structure') && t.includes('Attempted but not completed: domain registration.'))
})

test('"available" without a date or age never shows a fabricated value', () => {
  for (const over of [{ creationDate: null }, { ageDays: null }]) {
    const t = text(render(payload({ di: domain(over), performedDomain: 'available' })))
    assert.ok(t.includes('The registry data was incomplete'))
    assert.ok(!/\d+ days/.test(t) && !t.includes('March 3, 2019'))
  }
})

test('URL-structure indicators, coverage and summary are unaffected; no verdict or score', () => {
  const withDomain = text(render(payload({ di: domain({ ageDays: 3, creationDate: '2026-09-29T00:00:00.000Z', recentlyRegistered: true }), performedDomain: 'available' })))
  const without = text(render(payload({ di: undefined })))
  for (const t of [withDomain, without]) {
    assert.ok(t.includes('Test indicator title'))
    assert.ok(t.includes('1 indicator found in the address structure'))
    assert.ok(t.includes('Backend summary note.'))
    assert.ok(t.includes('Not implemented yet'))
    assert.ok(!/trust score|verdict|malicious site|dangerous|safe to use/i.test(t.replace('Backend summary note.', '')))
  }
  assert.ok(!without.includes('Domain registration '.trim() + ' Available'))
  assert.ok(!without.includes('Domain age'))
  assert.ok(withDomain.includes('3 days'))
})
