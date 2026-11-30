// Presentation helpers for the backend's `domainIntelligence` block.
// They only reformat what the API returned; nothing is estimated or defaulted to a date or age.

const STATUS = {
  available: { label: 'Available', headline: 'Registration date found', tone: 'good' },
  no_creation_date: { label: 'No usable date', headline: 'Lookup succeeded, but no usable registration date was available', tone: 'info' },
  not_found: { label: 'No record', headline: 'The registry returned no record for this domain', tone: 'info' },
  unsupported: { label: 'Not applicable', headline: 'This lookup does not apply to this address', tone: 'neutral' },
  rate_limited: { label: 'Rate limited', headline: 'The registry is temporarily limiting requests', tone: 'warn' },
  unavailable: { label: 'Unavailable', headline: 'The lookup could not be completed', tone: 'warn' },
}
const INCOMPLETE = { label: 'Incomplete', headline: 'The registry data was incomplete, so no date or age is shown', tone: 'warn' }
const UNKNOWN = { label: 'Unknown', headline: 'The lookup result could not be interpreted', tone: 'neutral' }

// Dates are shown in UTC, matching how the backend counts age in whole UTC days.
export function formatUtcDate(iso) {
  if (typeof iso !== 'string') return null
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return null
  return d.toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' })
}

const plural = (n, word) => `${n.toLocaleString('en-US')} ${word}${n === 1 ? '' : 's'}`

// 11372 -> "11,372 days (about 31 years and 207 days)". The years part is approximate (365-day years).
export function formatAge(days) {
  if (!Number.isInteger(days) || days < 0) return null
  if (days < 365) return plural(days, 'day')
  const years = Math.floor(days / 365)
  const rest = days - years * 365
  return `${plural(days, 'day')} (about ${plural(years, 'year')}${rest ? ` and ${plural(rest, 'day')}` : ''})`
}

export function describeDomainIntel(di) {
  if (!di || typeof di !== 'object' || Array.isArray(di)) return null
  const date = formatUtcDate(di.creationDate)
  const age = formatAge(di.ageDays)
  let key = STATUS[di.status] ? di.status : 'unknown'
  if (key === 'available' && (!date || !age)) key = 'incomplete' // never present a date or age we can't back up
  const base = key === 'incomplete' ? INCOMPLETE : key === 'unknown' ? UNKNOWN : STATUS[key]
  const checked = typeof di.checkedAt === 'string' && !Number.isNaN(new Date(di.checkedAt).getTime()) ? new Date(di.checkedAt) : null
  return {
    key,
    ...base,
    domain: typeof di.registrableDomain === 'string' && di.registrableDomain ? di.registrableDomain : null,
    registered: key === 'available' ? date : null,
    age: key === 'available' ? age : null,
    registry: typeof di.registry === 'string' && di.registry ? di.registry : null,
    checkedAt: checked ? checked.toLocaleString() : null,
    explanation: typeof di.explanation === 'string' && di.explanation ? di.explanation : null,
  }
}
