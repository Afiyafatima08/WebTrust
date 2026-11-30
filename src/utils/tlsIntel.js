import { formatUtcDate } from './domainIntel.js'

// Presentation helpers for the backend's `tlsIntelligence` block. They only reformat what the
// API returned: nothing is inferred, estimated or defaulted to a value. Certificate logic stays in the backend.

// tone: good (mint) | warn (amber) | neutral. Unavailable or inconclusive results are neutral, never alarming.
const STATUS = {
  valid: { label: 'Valid', headline: 'The certificate passed standard checks', tone: 'good' },
  expired: { label: 'Expired', headline: 'The certificate has expired', tone: 'warn' },
  not_yet_valid: { label: 'Not yet valid', headline: 'The certificate is not valid yet', tone: 'warn' },
  hostname_mismatch: { label: 'Name mismatch', headline: 'The certificate was issued for different names', tone: 'warn' },
  untrusted_chain: { label: 'Not trusted', headline: 'The certificate is not from a trusted authority', tone: 'warn' },
  invalid_certificate: { label: 'Invalid', headline: 'The certificate failed verification', tone: 'warn' },
  unsupported: { label: 'Not applicable', headline: 'This check does not apply to this address', tone: 'neutral' },
  blocked_destination: { label: 'Not checked', headline: 'No connection was made to this host', tone: 'neutral' },
  dns_failure: { label: 'Unavailable', headline: 'The host name could not be looked up', tone: 'neutral' },
  connection_failed: { label: 'Connection failed', headline: 'A secure connection could not be made', tone: 'neutral' },
  timeout: { label: 'Timed out', headline: 'The server did not respond in time', tone: 'neutral' },
  skipped: { label: 'Skipped', headline: 'The certificate check was skipped', tone: 'neutral' },
  error: { label: 'Unavailable', headline: 'The certificate check could not be completed', tone: 'neutral' },
}
const UNKNOWN = { label: 'Unknown', headline: 'The result could not be interpreted', tone: 'neutral' }

const plural = (n, word) => `${n.toLocaleString('en-US')} ${word}${n === 1 ? '' : 's'}`

export function formatIssuer(issuer) {
  if (!issuer || typeof issuer !== 'object') return null
  const parts = [issuer.commonName, issuer.organization, issuer.country].filter((p) => typeof p === 'string' && p.trim())
  return parts.length ? parts.join(' · ') : null
}

// daysUntilExpiration is a UTC calendar-day count from the backend; expirationStatus is the definitive state.
export function formatDays(cert) {
  if (!cert || !Number.isInteger(cert.daysUntilExpiration)) return null
  const n = cert.daysUntilExpiration
  if (cert.expirationStatus === 'expired') return n < 0 ? `Expired ${plural(-n, 'day')} ago` : 'Expired today'
  if (n < 0) return null // contradicts a non-expired state: show nothing rather than guess
  return n === 0 ? 'Expires today (UTC)' : plural(n, 'day')
}

// true/false are facts; null means the backend could not say (or never tried).
function triState(value, attempted) {
  if (value === true) return { value: 'Yes' }
  if (value === false) return { value: 'No' }
  return { value: attempted ? 'Not determined' : 'Not attempted', muted: true }
}
const text = (value, placeholder = 'Unavailable') => (value ? { value } : { value: placeholder, muted: true })

export function describeTlsIntel(t) {
  if (!t || typeof t !== 'object' || Array.isArray(t)) return null
  const key = STATUS[t.status] ? t.status : 'unknown'
  const base = STATUS[key] ?? UNKNOWN
  const attempted = t.connectionAttempted === true
  const cert = t.certificate && typeof t.certificate === 'object' ? t.certificate : null
  const names = Array.isArray(cert?.names) ? cert.names.filter((n) => typeof n === 'string' && n) : []
  const checked = typeof t.checkedAt === 'string' && !Number.isNaN(new Date(t.checkedAt).getTime()) ? new Date(t.checkedAt).toLocaleString() : null
  const host = typeof t.hostname === 'string' && t.hostname ? (Number.isInteger(t.port) ? `${t.hostname} (port ${t.port})` : t.hostname) : null

  const rows = [
    { label: 'Connection established', ...triState(t.connectionEstablished, attempted) },
    { label: 'Certificate chain verified', ...triState(t.chainVerified, attempted) },
    { label: 'Matches host name', ...triState(t.hostnameMatches, attempted) },
    ...(names.length ? [{ label: 'Certificate covers', value: names.join(', ') }] : []),
    { label: 'Issuer', ...text(formatIssuer(cert?.issuer)) },
    { label: 'Valid from', ...text(formatUtcDate(cert?.validFrom)) },
    { label: 'Expires', ...text(formatUtcDate(cert?.validTo)) },
    { label: 'Days until expiration', ...text(formatDays(cert)) },
    { label: 'TLS version', ...text(typeof t.protocol === 'string' && t.protocol ? t.protocol : null) },
    { label: 'Host checked', ...text(host, 'Not applicable') },
    { label: 'Checked at', ...text(checked) },
  ]
  if (rows.length % 2 === 1) rows[rows.length - 1].wide = true // avoid an empty cell in the two-column grid

  return {
    key,
    ...base,
    rows,
    explanation: typeof t.explanation === 'string' && t.explanation ? t.explanation : null,
  }
}
