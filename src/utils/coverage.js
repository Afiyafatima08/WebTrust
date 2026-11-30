// Wording for the "What was checked" list and the notice above the results.
// Everything derives from the backend's `coverage` data.

const NAMES = { url_structure: 'URL structure', domain: 'domain registration', tls: 'SSL/TLS certificate', threat_intelligence: 'threat intelligence' }
const nameOf = (c) => NAMES[c.id] ?? c.label

export function naturalList(items) {
  if (items.length <= 1) return items.join('')
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`
}

// Completed / attempted-but-failed / not run. "Not implemented" checks are covered by the static sentence.
export function summarizeCoverage(coverage) {
  const done = coverage.performed.map(nameOf)
  const failed = coverage.notPerformed.filter((c) => ['check_failed', 'lookup_failed', 'rate_limited', 'quota_exceeded'].includes(c.status)).map(nameOf)
  const notRun = coverage.notPerformed.filter((c) => ['unsupported', 'blocked', 'skipped', 'not_configured'].includes(c.status)).map(nameOf)
  return {
    title: done.length ? `${done.length > 1 ? 'Completed checks' : 'Completed check'}: ${naturalList(done)}` : 'No checks were completed',
    lines: [
      failed.length && `Attempted but not completed: ${naturalList(failed)}.`,
      notRun.length && `Not run: ${naturalList(notRun)}.`,
    ].filter(Boolean),
  }
}

const TLS_OUTCOME = {
  valid: ['Completed: certificate valid', 'good'],
  expired: ['Completed: certificate expired', 'warn'],
  not_yet_valid: ['Completed: not yet valid', 'warn'],
  hostname_mismatch: ['Completed: name mismatch', 'warn'],
  untrusted_chain: ['Completed: not trusted', 'warn'],
  invalid_certificate: ['Completed: certificate invalid', 'warn'],
}
const THREAT_OUTCOME = {
  report_found: ['Completed: report retrieved', 'info'],
  no_report: ['Completed: no report found', 'info'],
}
const DOMAIN_OUTCOME = {
  no_creation_date: ['Looked up, no usable date', 'info'],
  not_found: ['Looked up, no record found', 'info'],
}

// Right-hand text for a check that completed. A completed check is not necessarily a good result.
export function performedLabel(c) {
  const hit = c.id === 'tls' ? TLS_OUTCOME[c.outcome] : c.id === 'domain' ? DOMAIN_OUTCOME[c.outcome] : c.id === 'threat_intelligence' ? THREAT_OUTCOME[c.outcome] : null
  return hit ? { text: hit[0], tone: hit[1] } : { text: 'Checked', tone: 'good' }
}

const STATUS_FALLBACK = { not_configured: 'Not configured', quota_exceeded: 'Quota used up', rate_limited: 'Rate limited', skipped: 'Skipped', unsupported: 'Not supported for this address' }

// Right-hand text for a check that did not complete.
export function notPerformedLabel(c) {
  if (c.status === 'not_implemented') return 'Not implemented yet'
  if (c.status === 'check_failed') return 'Attempted, but failed'
  return c.reason || STATUS_FALLBACK[c.status] || 'Not run'
}
