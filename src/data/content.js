import { Link2, Lock, Radar, Sparkles, ClipboardPaste, ScanSearch, BookOpenCheck, ShieldQuestion, Fish, Eye, FileWarning } from 'lucide-react'

export const navLinks = [
  { label: 'Home', href: '/#home' },
  { label: 'How It Works', href: '/#how-it-works' },
  { label: 'Security Guide', href: '/#security-guide' },
  { label: 'About', href: '/#about' },
]

export const capabilities = [
  { icon: Link2, title: 'URL Analysis', text: 'Reads the address for tricks used to imitate real sites.' },
  { icon: Lock, title: 'Security Signals', text: 'Looks at encryption, certificates and domain details.' },
  { icon: Radar, title: 'Threat Intelligence', text: 'Compares the site against known threat sources.' },
  { icon: Sparkles, title: 'Beginner Friendly', text: 'Every finding comes with a plain-language explanation.' },
]

// Explanations shown when someone selects a part of the URL in the hero.
export const urlPartHelp = {
  protocol: { label: 'Protocol', text: 'https means the connection is encrypted. Plain http is not, so anything you type can be read in transit.' },
  subdomain: { label: 'Subdomain', text: 'Anyone who owns a domain can create these freely. Scammers often place a trusted brand name here.' },
  domain: { label: 'Domain', text: 'This identifies who owns the site. Check this part first, letter by letter.' },
  tld: { label: 'Ending', text: 'The ending alone does not prove a site is safe or unsafe, but some endings are more common in scam sites.' },
  path: { label: 'Page path', text: 'Which page you are on. Anyone can write anything here, so it says nothing about who runs the site.' },
}

export const steps = [
  { icon: ClipboardPaste, title: 'Enter a URL', text: 'Paste the website you want to investigate.' },
  { icon: ScanSearch, title: 'We analyze', text: 'The platform checks multiple security and trust signals.' },
  { icon: BookOpenCheck, title: 'Understand the results', text: 'Get a simple explanation of what the findings mean and what you should do.' },
]

export const guides = [
  { icon: Link2, title: 'How to identify suspicious URLs', text: 'Spot look-alike spellings, odd subdomains and long, tangled addresses.' },
  { icon: Lock, title: 'What HTTPS actually means', text: 'The padlock protects the connection. It does not vouch for the site.' },
  { icon: Fish, title: 'How phishing websites work', text: 'See how a fake page collects passwords and what happens next.' },
  { icon: FileWarning, title: 'Warning signs of fake websites', text: 'Pressure to act fast, unusual payment requests and missing contact details.' },
]

export const answers = [
  { icon: Eye, q: 'What was found?', a: 'The specific signal, in plain words.' },
  { icon: ShieldQuestion, q: 'Why does it matter?', a: 'How it could affect you.' },
  { icon: Sparkles, q: 'What should you do?', a: 'One clear next step.' },
]
