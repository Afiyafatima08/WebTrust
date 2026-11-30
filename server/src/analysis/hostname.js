import { parse } from 'tldts'

// Registrable-domain split using the Public Suffix List via tldts
// (keep the dependency updated to refresh the list).
export function splitHostname(hostname) {
  const labels = hostname.split('.')
  const p = parse(hostname)
  if (p.domain && p.publicSuffix) {
    return {
      labels,
      suffix: p.publicSuffix,
      domainLabel: p.domain.slice(0, -(p.publicSuffix.length + 1)),
      registrableDomain: p.domain,
      subdomainLabels: p.subdomain ? p.subdomain.split('.') : [],
    }
  }
  // The hostname is itself a public suffix (e.g. "co.uk"): fall back to the last label.
  const domainLabel = labels[labels.length - 2] ?? labels[0]
  return {
    labels,
    suffix: labels[labels.length - 1],
    domainLabel,
    registrableDomain: labels.slice(-2).join('.'),
    subdomainLabels: labels.slice(0, -2),
  }
}
