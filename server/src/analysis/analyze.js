import { domainToUnicode } from 'node:url'
import { validateUrl } from '../validation/url.js'
import { runUrlChecks } from './urlChecks.js'
import { splitHostname } from './hostname.js'
import { internalErrorResult } from '../tls/tlsIntel.js'
import { internalThreatErrorResult } from '../threat/virusTotal.js'

const SEVERITIES = ['high', 'medium', 'low', 'info']

const DOMAIN_CHECK = { id: 'domain', label: 'Domain registration and age' }

// Label avoids a leading acronym because the results page lowercases the first letter of later labels.
const THREAT_CHECK = { id: 'threat_intelligence', label: 'Threat intelligence' }
const TLS_CHECK = { id: 'tls', label: 'Security certificate (SSL/TLS)' }

// Checks that do not exist yet. Reported honestly as not done.
const NOT_IMPLEMENTED = [
  { id: 'reputation', label: 'Reputation' },
  { id: 'website_signals', label: 'Website content and behavior' },
].map((c) => ({ ...c, status: 'not_implemented', reason: 'This check is not available yet.' }))

// A lookup that got an answer from the registry counts as performed; one that
// failed or does not apply is listed as not performed, with the reason.
const ANSWERED = ['available', 'no_creation_date', 'not_found']
const NOT_PERFORMED_REASON = {
  unsupported: 'Not supported for this address.',
  rate_limited: 'The registry is limiting requests. Try again later.',
  unavailable: 'The lookup failed this time. Try again later.',
}
function domainCoverage(di) {
  if (ANSWERED.includes(di.status)) return { performed: { ...DOMAIN_CHECK, outcome: di.status } }
  const status = di.status === 'unavailable' ? 'lookup_failed' : di.status
  return { notPerformed: { ...DOMAIN_CHECK, status, reason: NOT_PERFORMED_REASON[di.status] } }
}

// Same convention as the domain check: an answer about the certificate is "performed"
// (with the outcome); skipped, unsupported, blocked and failed attempts are not.
const TLS_ANSWERED = ['valid', 'expired', 'not_yet_valid', 'hostname_mismatch', 'untrusted_chain', 'invalid_certificate']
function tlsCoverage(t) {
  if (TLS_ANSWERED.includes(t.status)) return { performed: { ...TLS_CHECK, outcome: t.status } }
  if (t.status === 'unsupported') return { notPerformed: { ...TLS_CHECK, status: 'unsupported', reason: 'Not supported for this address.' } }
  if (t.status === 'blocked_destination') return { notPerformed: { ...TLS_CHECK, status: 'blocked', reason: 'Not checked: the host resolves to a non-public address.' } }
  if (t.status === 'skipped') return { notPerformed: { ...TLS_CHECK, status: 'skipped', reason: t.reason === 'busy' ? 'Skipped because the server is busy. Try again later.' : 'This check is turned off on this server.' } }
  return { notPerformed: { ...TLS_CHECK, status: 'check_failed', reason: 'The connection attempt failed this time. Try again later.' } }
}

// A lookup that reached the provider and got an answer (report or "no report") is performed.
// Not configured, disabled, unsupported and failed lookups are not, each with its own status.
const THREAT_ANSWERED = ['report_found', 'no_report']
const THREAT_NOT_PERFORMED = {
  not_configured: ['not_configured', 'Not configured on this server.'],
  disabled: ['skipped', 'This check is turned off on this server.'],
  unsupported: ['unsupported', 'Not supported for this address.'],
  rate_limited: ['rate_limited', 'The provider is limiting requests. Try again later.'],
  quota_exceeded: ['quota_exceeded', 'The provider’s request quota has been used up. Try again later.'],
}
function threatCoverage(t) {
  if (THREAT_ANSWERED.includes(t.status)) return { performed: { ...THREAT_CHECK, outcome: t.status } }
  const [status, reason] = THREAT_NOT_PERFORMED[t.status] ?? ['check_failed', 'The lookup failed this time. Try again later.']
  return { notPerformed: { ...THREAT_CHECK, status, reason } }
}

function buildObservations({ url, raw, hostname, ipVersion }) {
  const obs = [
    { id: 'scheme', label: 'Protocol', value: url.protocol.replace(':', '') },
    { id: 'hostname', label: 'Host', value: hostname },
    { id: 'host_type', label: 'Host type', value: ipVersion ? `IPv${ipVersion} address` : 'domain name' },
  ]
  if (!ipVersion) {
    const { subdomainLabels, suffix, registrableDomain } = splitHostname(hostname)
    const unicode = domainToUnicode(hostname)
    if (unicode && unicode !== hostname) obs.push({ id: 'unicode_host', label: 'Host (as displayed)', value: unicode })
    if (subdomainLabels.length) obs.push({ id: 'subdomain', label: 'Subdomain', value: subdomainLabels.join('.') })
    obs.push({ id: 'registrable_domain', label: 'Domain (approximate)', value: registrableDomain })
    obs.push({ id: 'ending', label: 'Domain ending', value: `.${suffix}` })
  }
  obs.push({ id: 'port', label: 'Port', value: url.port || 'default' })
  obs.push({ id: 'path', label: 'Path', value: url.pathname })
  obs.push({ id: 'has_query', label: 'Has query string', value: url.search !== '' })
  obs.push({ id: 'url_length', label: 'Address length', value: raw.length })
  return obs
}

export async function analyzeUrl(input, { domainIntel, tlsIntel, threatIntel }) {
  const checked = validateUrl(input)
  // Registry lookup only: the submitted website itself is never contacted.
  // Both lookups are independent and never throw; a TLS failure can not cost us the other results.
  const [domainIntelligence, tlsIntelligence, threatIntelligence] = await Promise.all([
    domainIntel.lookup(checked.hostname),
    Promise.resolve().then(() => tlsIntel.inspect(checked.hostname)).catch(() => internalErrorResult(checked.hostname)),
    // Evidence from VirusTotal about existing reports only; never a scan, never the submitted site.
    Promise.resolve().then(() => threatIntel.lookup({ url: checked.url, hostname: checked.hostname, ipVersion: checked.ipVersion })).catch(() => internalThreatErrorResult()),
  ])
  const domain = domainCoverage(domainIntelligence)
  const tlsCov = tlsCoverage(tlsIntelligence)
  const threatCov = threatCoverage(threatIntelligence)
  const indicators = runUrlChecks(checked)
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))
  const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, indicators.filter((i) => i.severity === s).length]))

  return {
    submittedUrl: checked.raw,
    normalizedUrl: checked.url.href,
    analyzedAt: new Date().toISOString(),
    // True only when a network connection to the submitted host was opened (the TLS check on port 443).
    // DNS lookups and registry (RDAP) queries do not count. Before Stage 4 this was always false.
    websiteContacted: tlsIntelligence.connectionAttempted === true,
    pageContentFetched: false, // no web page is ever requested and no redirects are followed
    observations: buildObservations(checked), // facts contained in the address
    indicators, // patterns sometimes seen in malicious links, not proof
    domainIntelligence, // registration data from RDAP; separate from URL-structure findings
    tlsIntelligence, // certificate facts from a verified TLS handshake; separate from everything else
    threatIntelligence, // existing VirusTotal reports for the domain and the URL, kept separate; not a verdict
    summary: {
      indicatorsFound: indicators.length,
      bySeverity,
      note: 'Indicators are patterns, not proof. Finding none does not mean a website is safe, because most checks are not implemented yet.',
    },
    coverage: {
      performed: [{ id: 'url_structure', label: 'URL structure' }, ...(domain.performed ? [domain.performed] : []), ...(tlsCov.performed ? [tlsCov.performed] : []), ...(threatCov.performed ? [threatCov.performed] : [])],
      notPerformed: [...(domain.notPerformed ? [domain.notPerformed] : []), ...(tlsCov.notPerformed ? [tlsCov.notPerformed] : []), ...(threatCov.notPerformed ? [threatCov.notPerformed] : []), ...NOT_IMPLEMENTED],
    },
  }
}
