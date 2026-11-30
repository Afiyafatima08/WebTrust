import { domainToUnicode } from 'node:url'
import { splitHostname } from './hostname.js'

// Each check looks only at the URL text. Results are indicators: patterns that
// are sometimes seen in malicious links, but also in legitimate ones.
const indicator = (id, severity, title, whatWasFound, whyItMatters, whatToDo, evidence = []) =>
  ({ id, severity, title, whatWasFound, whyItMatters, whatToDo, evidence })

const BRANDS = ['paypal', 'google', 'microsoft', 'apple', 'amazon', 'facebook', 'instagram', 'whatsapp',
  'netflix', 'linkedin', 'dropbox', 'paytm', 'phonepe', 'hdfcbank', 'icicibank', 'sbi', 'irctc']
const LURE_WORDS = ['login', 'signin', 'verify', 'secure', 'account', 'update', 'confirm', 'password',
  'wallet', 'banking', 'billing', 'recover', 'unlock']
const RISKY_TLDS = new Set(['tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click', 'zip', 'mov', 'icu', 'cyou', 'buzz', 'rest'])
const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at'])
const TLD_LABELS = new Set(['com', 'net', 'org', 'in', 'co'])
const tokens = (s) => s.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)

export function runUrlChecks({ url, raw, hostname, ipVersion, rawHost }) {
  const out = []
  const isIp = ipVersion !== 0
  const parts = isIp ? null : splitHostname(hostname)
  const lureHits = [...new Set([...tokens(hostname), ...tokens(url.pathname)].filter((t) => LURE_WORDS.includes(t)))]

  if (url.protocol === 'http:') out.push(indicator('insecure_scheme', 'medium', 'Address starts with http://',
    'The address uses http:// rather than https://.',
    'Information sent to a site opened this way is not encrypted and could be read or changed on the way.',
    'Avoid entering passwords or personal details. Look for the https:// version of the site.'))

  if (isIp) {
    out.push(indicator('ip_host', 'medium', 'Address uses an IP number instead of a name',
      `The site is identified by the number ${hostname} rather than a domain name.`,
      'Real services almost always use a domain name. Links built on bare numbers are often used to hide who runs a site.',
      'Do not sign in or pay on this page unless you were given this exact address by someone you trust.', [hostname]))
    if (ipVersion === 4 && rawHost !== hostname) out.push(indicator('numeric_obfuscation', 'high', 'IP number is written in a disguised form',
      `The address was typed as "${rawHost}", which browsers convert to ${hostname}.`,
      'Writing an IP number in decimal or hex form hides it from quick visual checks and has little legitimate use.',
      'Treat the link with strong suspicion and do not open it.', [rawHost, hostname]))
  }

  if (url.username || url.password) {
    const lookalike = url.username.includes('.')
    out.push(indicator('embedded_credentials', lookalike ? 'high' : 'medium', 'Address contains a hidden "user@" section',
      `Text before an @ sign (${url.username}) sits in front of the real host, ${hostname}.`,
      'Browsers ignore that part and go to the host after the @. Attackers use it to make a link look like it belongs to a trusted site.',
      `Read the address after the @ sign. The site you would actually visit is ${hostname}.`, [url.username, hostname]))
  }

  const labels = hostname.split('.')
  const idn = labels.filter((l) => l.startsWith('xn--'))
  if (idn.length) {
    const unicode = domainToUnicode(hostname)
    const mixed = domainToUnicode(idn[0]) && labels.some((l) => {
      const u = domainToUnicode(l)
      return /[a-z]/i.test(u) && /[^\u0000-\u007f]/.test(u)
    })
    out.push(indicator('punycode_host', mixed ? 'medium' : 'low', 'Address uses non-English characters',
      `The domain is written in international characters and appears as "${unicode}".`,
      'Some characters from other alphabets look identical to English letters, which attackers use to imitate real sites. Many legitimate sites also use them.',
      'Compare the address letter by letter with the site you expect, or type the address yourself.', [hostname, unicode]))
  }

  if (parts) {
    const { subdomainLabels, domainLabel, suffix, registrableDomain } = parts
    const subTokens = subdomainLabels.flatMap(tokens)
    const brandInSub = BRANDS.find((b) => subTokens.includes(b) && domainLabel !== b)
    if (brandInSub) out.push(indicator('brand_in_subdomain', subdomainLabels.some((l) => TLD_LABELS.has(l)) ? 'high' : 'medium',
      `"${brandInSub}" appears before the real domain`,
      `The name "${brandInSub}" is in the subdomain, but the site's actual domain is ${registrableDomain}.`,
      'Anyone can create subdomains with any name. The part just before the ending is the domain that identifies who owns the site.',
      `Check that ${registrableDomain} is the organization you expect before entering any information.`, [hostname]))

    const domTokens = domainLabel.toLowerCase().split('-')
    const brandInDomain = BRANDS.find((b) => domTokens.includes(b) && domainLabel !== b)
    if (brandInDomain && !brandInSub) {
      const withLure = domTokens.some((t) => LURE_WORDS.includes(t))
      out.push(indicator('brand_in_domain', withLure ? 'medium' : 'low', `Domain name contains "${brandInDomain}"`,
        `The domain ${registrableDomain} includes the brand name "${brandInDomain}"${withLure ? ' along with an action word' : ''}.`,
        'Fake sites often add a trusted name to their own domain. Unofficial fan, shop or partner sites also do this.',
        'Confirm through the brand’s official site or app that this is a real address.', [registrableDomain]))
    }

    if (subdomainLabels.length >= 3) out.push(indicator('deep_subdomains', 'low', 'Unusually many subdomain levels',
      `The address has ${subdomainLabels.length} levels before the domain (${subdomainLabels.join('.')}).`,
      'Long chains can bury the real domain at the end and make addresses hard to read.',
      `Focus on the ending: the site belongs to ${registrableDomain}.`, [hostname]))

    if ((hostname.match(/-/g) || []).length >= 3) out.push(indicator('many_hyphens', 'low', 'Many hyphens in the domain',
      'The domain name contains three or more hyphens.',
      'Strings of hyphenated words are common in throwaway domains made to look official.',
      'Check whether you expected a name this long, or find the site through a search engine instead.', [hostname]))

    const tld = labels[labels.length - 1]
    if (RISKY_TLDS.has(tld)) out.push(indicator('uncommon_ending', 'low', `Address ends in ".${tld}"`,
      `The domain ending is ".${tld}".`,
      'Some endings are cheap or free and used far more often for unwanted sites. Plenty of legitimate sites use them too, so this is a weak signal.',
      'Do not rely on this alone. Look at the other findings.', [`.${tld}`]))

    if (SHORTENERS.has(registrableDomain)) out.push(indicator('link_shortener', 'low', 'Shortened link',
      `${registrableDomain} is a link-shortening service.`,
      'A shortened link hides its real destination. This tool has not followed the link, so the destination is unknown.',
      'Use a preview feature from the shortener if it has one, or ask the sender for the full address.', [registrableDomain]))
  }

  if (lureHits.length >= 2) out.push(indicator('lure_words', 'low', 'Several account-related words in the address',
    `The address contains these words: ${lureHits.join(', ')}.`,
    'Phishing pages often use words like these to look like a sign-in or security step. Genuine sites use them too.',
    'Check the domain first. Words in the path do not show who runs the site.', lureHits))

  if (url.port) out.push(indicator('nonstandard_port', 'low', 'Unusual port number',
    `The address connects on port ${url.port} instead of the standard web port.`,
    'Everyday public sites rarely need this. It is more common on test servers and temporary setups.',
    'Make sure you trust whoever gave you this address.', [url.port]))

  if (/https?(:|%3a)(\/\/|%2f%2f)/i.test(url.search)) out.push(indicator('nested_url', 'low', 'Another web address inside the link',
    'The part after "?" contains a second web address.',
    'Links like this can redirect you somewhere else after you click.',
    'Check where the link claims to go and where it came from.', []))

  if (raw.length > 150) out.push(indicator('long_url', 'low', 'Very long address',
    `The address is ${raw.length} characters long.`,
    'Very long addresses can hide the important part. Tracking links are often long too.',
    'Read the domain at the start rather than the whole address.', []))

  return out
}
