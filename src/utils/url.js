// Display-only helpers. This does NOT analyze a site; it only checks the text
// is shaped like a web address and splits it so the UI can explain each part.

export function normalizeUrl(raw) {
  const value = (raw || '').trim()
  if (!value) return { error: 'empty' }
  if (/\s/.test(value)) return { error: 'invalid' }
  const withProtocol = /^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `https://${value}`
  try {
    const url = new URL(withProtocol)
    if (!['http:', 'https:'].includes(url.protocol)) return { error: 'invalid' }
    if (!url.hostname.includes('.') || url.hostname.endsWith('.')) return { error: 'invalid' }
    return { url }
  } catch {
    return { error: 'invalid' }
  }
}

// Naive split (last label = ending, one before = domain). Replace with a
// public-suffix-list library later so ".co.uk" style endings are handled.
export function splitUrl(url) {
  const labels = url.hostname.split('.')
  const isIp = /^\d+(\.\d+){3}$/.test(url.hostname)
  const path = url.pathname === '/' && !url.search ? '' : url.pathname + url.search
  const protocol = url.protocol.replace(':', '')
  if (isIp) return { protocol, subdomain: '', domain: url.hostname, tld: '', path }
  return {
    protocol,
    subdomain: labels.slice(0, -2).join('.'),
    domain: labels.slice(-2, -1)[0],
    tld: labels.slice(-1)[0],
    path,
  }
}
