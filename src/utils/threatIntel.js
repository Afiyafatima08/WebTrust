import { formatUtcDate } from './domainIntel.js'

// Presentation helpers for the backend's `threatIntelligence` block. They only reformat what the API
// returned: nothing is inferred, summed, defaulted to zero or turned into a score or verdict.
// Missing counts stay "Not reported". A missing report is never shown as zero detections.

// tone: info (aqua) | warn (amber) | neutral. Nothing here is "good": a report with no detections is not a safety statement.
const OVERALL = {
  report_found: { label: 'Report found', headline: 'VirusTotal has an existing report', tone: 'info' },
  no_report: { label: 'No report', headline: 'VirusTotal has no existing report', tone: 'neutral' },
  not_configured: { label: 'Not configured', headline: 'Threat intelligence is not set up on this server', tone: 'neutral' },
  disabled: { label: 'Turned off', headline: 'Threat intelligence is turned off on this server', tone: 'neutral' },
  unsupported: { label: 'Not applicable', headline: 'No threat lookup applies to this address', tone: 'neutral' },
  rate_limited: { label: 'Rate limited', headline: 'The lookup limit was reached', tone: 'neutral' },
  quota_exceeded: { label: 'Quota used up', headline: 'The provider’s request quota is used up', tone: 'neutral' },
  auth_failed: { label: 'Access problem', headline: 'The provider did not accept this server’s access', tone: 'neutral' },
  timeout: { label: 'Timed out', headline: 'The provider did not answer in time', tone: 'neutral' },
  unavailable: { label: 'Unavailable', headline: 'The lookup could not be completed', tone: 'neutral' },
  error: { label: 'Unavailable', headline: 'The threat check could not be completed', tone: 'neutral' },
}
const UNKNOWN_OVERALL = { label: 'Unknown', headline: 'The result could not be interpreted', tone: 'neutral' }

const REPORT_STATUS = {
  not_found: { label: 'No report', tone: 'neutral' },
  unsupported: { label: 'Not applicable', tone: 'neutral' },
  skipped: { label: 'Not sent', tone: 'neutral' },
  rate_limited: { label: 'Rate limited', tone: 'neutral' },
  quota_exceeded: { label: 'Quota used up', tone: 'neutral' },
  auth_failed: { label: 'Access problem', tone: 'neutral' },
  timeout: { label: 'Timed out', tone: 'neutral' },
  unavailable: { label: 'Unavailable', tone: 'neutral' },
  malformed_response: { label: 'Unreadable', tone: 'neutral' },
  error: { label: 'Unavailable', tone: 'neutral' },
}
const DETECTION_BADGE = {
  reported: { label: 'Detections reported', tone: 'warn' }, // amber: a provider finding, not a verdict
  none_reported: { label: 'No detections reported', tone: 'neutral' },
  unknown: { label: 'Counts not provided', tone: 'neutral' },
}
const DETECTION_TEXT = { reported: 'Reported by vendors', none_reported: 'None reported', unknown: 'Not provided' }

const FALLBACK_PRIVACY = 'Looking up a domain or URL on VirusTotal shares it with VirusTotal. This tool retrieves existing reports only and does not request a scan.'
const INTRO = 'VirusTotal is a third-party service. Its counts come from security vendors, can include mistakes, and zero reported detections does not prove a site is safe.'

const count = (v) => (Number.isInteger(v) && v >= 0 ? v.toLocaleString('en-US') : null)
const signed = (v) => (Number.isInteger(v) ? v.toLocaleString('en-US') : null)
const text = (value, placeholder = 'Not reported') => (value !== null && value !== undefined && value !== '' ? { value } : { value: placeholder, muted: true })

// "2026-09-30T08:00:00.000Z" -> "September 30, 2026, 08:00 UTC"
export function formatUtcDateTime(iso) {
  const date = formatUtcDate(iso)
  if (!date) return null
  const d = new Date(iso)
  const pad = (n) => String(n).padStart(2, '0')
  return `${date}, ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`
}

// Shows what was sent without exposing credentials, query values or fragments.
export function redactIndicator(value) {
  if (typeof value !== 'string' || !value) return null
  let out = value.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/@?#]*@/i, '$1')
  const q = out.indexOf('?')
  if (q !== -1) out = `${out.slice(0, q)}?…`
  const h = out.indexOf('#')
  if (h !== -1) out = `${out.slice(0, h)}#…`
  return out.slice(0, 300)
}

function describeReport(kind, r) {
  const title = kind === 'domain' ? 'Domain report' : 'URL report'
  const caption = kind === 'domain' ? 'About the registrable domain as a whole' : 'About this exact address only'
  const explanation = typeof r.explanation === 'string' && r.explanation ? r.explanation : null
  const looked = redactIndicator(r.queried)
  const retrieved = formatUtcDateTime(r.retrievedAt)

  if (r.status === 'found') {
    const detections = DETECTION_BADGE[r.detections] ? r.detections : 'unknown'
    const badge = DETECTION_BADGE[detections]
    const s = r.stats && typeof r.stats === 'object' ? r.stats : null
    const rows = [
      ...(looked ? [{ label: 'Looked up', value: looked }] : []),
      { label: 'Detections', ...text(DETECTION_TEXT[detections], 'Not provided'), ...(detections === 'unknown' ? { muted: true } : {}) },
    ]
    if (s) {
      rows.push({ label: 'Malicious', ...text(count(s.malicious)) }, { label: 'Suspicious', ...text(count(s.suspicious)) },
        { label: 'Harmless', ...text(count(s.harmless)) }, { label: 'Undetected', ...text(count(s.undetected)) })
    }
    if (count(r.totalResults) !== null) rows.push({ label: 'Results counted', value: count(r.totalResults) })
    if (signed(r.reputation) !== null) rows.push({ label: 'Community reputation (VirusTotal)', value: signed(r.reputation) })
    rows.push({ label: 'Last analyzed', ...text(formatUtcDateTime(r.lastAnalysisDate), 'Unavailable') })
    if (kind === 'url') rows.push({ label: 'First submitted', ...text(formatUtcDate(r.firstSubmissionDate), 'Unavailable') })
    rows.push({ label: 'Data', value: r.fromCache ? `Saved copy${retrieved ? `, retrieved ${retrieved}` : ''}` : retrieved ? `Retrieved ${retrieved}` : 'Retrieved just now' })
    if (rows.length % 2 === 1) rows[rows.length - 1].wide = true
    return { kind, title, caption, key: 'found', ...badge, rows, explanation, showReputationNote: signed(r.reputation) !== null }
  }

  const base = REPORT_STATUS[r.status] ?? { label: 'Unknown', tone: 'neutral' }
  // No counts at all for anything that is not a retrieved report: absence must never read as "0".
  const rows = [
    ...(looked ? [{ label: 'Looked up', value: looked }] : []),
    ...(r.status === 'not_found' && retrieved ? [{ label: 'Checked', value: retrieved }] : []),
  ]
  if (rows.length % 2 === 1) rows[rows.length - 1].wide = true // no empty cell in the two-column grid
  return { kind, title, caption, key: REPORT_STATUS[r.status] ? r.status : 'unknown', ...base, rows, explanation, showReputationNote: false }
}

export function describeThreatIntel(t) {
  if (!t || typeof t !== 'object' || Array.isArray(t)) return null
  const key = OVERALL[t.status] ? t.status : 'unknown'
  const base = OVERALL[key] ?? UNKNOWN_OVERALL
  const reports = [['domain', t.domainReport], ['url', t.urlReport]]
    .filter(([, r]) => r && typeof r === 'object' && !Array.isArray(r))
    .map(([kind, r]) => describeReport(kind, r))

  const sent = Array.isArray(t.disclosure?.sharedWithProvider) ? t.disclosure.sharedWithProvider.map(redactIndicator).filter(Boolean) : []
  const anyCached = [t.domainReport, t.urlReport].some((r) => r && r.fromCache === true)
  const sharing = sent.length
    ? `Sent to VirusTotal in this check: ${sent.join(' and ')}.`
    : anyCached ? 'No new request was sent to VirusTotal for this check; saved results were used.' : 'Nothing was sent to VirusTotal in this check.'
  const backendNote = typeof t.disclosure?.note === 'string' && t.disclosure.note ? t.disclosure.note : null
  const scan = t.disclosure?.scanRequested === true ? 'A scan was requested for this check.' : null

  const partial = t.reason === 'partial_lookup_failure' ? ' One of the two lookups did not complete.' : ''
  return {
    key,
    ...base,
    explanation: typeof t.explanation === 'string' && t.explanation ? `${t.explanation}${partial}` : null,
    reports,
    privacy: { intro: INTRO, sharing, note: [backendNote ?? FALLBACK_PRIVACY, scan].filter(Boolean).join(' ') },
  }
}
