import { test } from 'node:test'
import assert from 'node:assert/strict'
import { describeDomainIntel, formatAge, formatUtcDate } from './domainIntel.js'

const base = { status: 'available', reason: null, registrableDomain: 'acme-shop.net', creationDate: '2019-03-03T10:00:00.000Z', ageDays: 2404,
  recentlyRegistered: false, registry: 'rdap.registry.test', checkedAt: '2026-10-02T12:00:00.000Z', explanation: 'Backend text.' }

test('formatAge', () => {
  assert.equal(formatAge(0), '0 days')
  assert.equal(formatAge(1), '1 day')
  assert.equal(formatAge(364), '364 days')
  assert.equal(formatAge(365), '365 days (about 1 year)')
  assert.equal(formatAge(2404), '2,404 days (about 6 years and 214 days)')
  assert.equal(formatAge(11372), '11,372 days (about 31 years and 57 days)')
  for (const bad of [null, undefined, -1, 1.5, '10', NaN]) assert.equal(formatAge(bad), null, String(bad))
})

test('formatUtcDate uses UTC and rejects bad input', () => {
  assert.equal(formatUtcDate('2019-03-03T23:59:59.000Z'), 'March 3, 2019')
  assert.equal(formatUtcDate('2019-03-04T00:00:00.000Z'), 'March 4, 2019')
  for (const bad of [null, undefined, '', 'garbage', 5]) assert.equal(formatUtcDate(bad), null)
})

test('available: values come from the response', () => {
  const v = describeDomainIntel(base)
  assert.equal(v.key, 'available')
  assert.equal(v.domain, 'acme-shop.net')
  assert.equal(v.registered, 'March 3, 2019')
  assert.equal(v.age, '2,404 days (about 6 years and 214 days)')
  assert.equal(v.registry, 'rdap.registry.test')
  assert.equal(v.explanation, 'Backend text.')
})

test('every non-available status shows no date and no age', () => {
  const headlines = {
    no_creation_date: /no usable registration date/, not_found: /no record/, unsupported: /does not apply/,
    rate_limited: /temporarily limiting/, unavailable: /could not be completed/,
  }
  for (const [status, re] of Object.entries(headlines)) {
    const v = describeDomainIntel({ ...base, status, creationDate: null, ageDays: null })
    assert.equal(v.key, status)
    assert.match(v.headline, re)
    assert.equal(v.registered, null, status)
    assert.equal(v.age, null, status)
  }
})

test('a date or age is never shown without backing data', () => {
  assert.equal(describeDomainIntel({ ...base, creationDate: null }).key, 'incomplete')
  assert.equal(describeDomainIntel({ ...base, ageDays: null }).key, 'incomplete')
  assert.equal(describeDomainIntel({ ...base, creationDate: 'garbage' }).key, 'incomplete')
  const stray = describeDomainIntel({ ...base, status: 'not_found' }) // inconsistent payload: date present on a non-available status
  assert.equal(stray.registered, null)
  assert.equal(stray.age, null)
})

test('missing or odd payloads', () => {
  assert.equal(describeDomainIntel(undefined), null)
  assert.equal(describeDomainIntel(null), null)
  assert.equal(describeDomainIntel([]), null)
  assert.equal(describeDomainIntel({ ...base, status: 'something_new' }).key, 'unknown')
  const sparse = describeDomainIntel({ status: 'unsupported' })
  assert.equal(sparse.domain, null)
  assert.equal(sparse.registry, null)
  assert.equal(sparse.checkedAt, null)
  assert.equal(sparse.explanation, null)
})
