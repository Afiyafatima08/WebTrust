import { useState } from 'react'
import { urlPartHelp } from '../data/content.js'

const tone = {
  protocol: 'text-mint border-mint/40 bg-mint/10',
  subdomain: 'text-amberx border-amberx/40 bg-amberx/10',
  domain: 'text-aqua border-aqua/50 bg-aqua/10',
  tld: 'text-violet-300 border-violet-300/40 bg-violet-300/10',
  path: 'text-mist/70 border-white/20 bg-white/5',
}

// Builds the token list in reading order, skipping empty parts.
function tokens(p) {
  const list = []
  list.push({ key: 'protocol', text: `${p.protocol}://` })
  if (p.subdomain) list.push({ key: 'subdomain', text: `${p.subdomain}.` })
  list.push({ key: 'domain', text: p.domain })
  if (p.tld) list.push({ key: 'tld', text: `.${p.tld}` })
  if (p.path) list.push({ key: 'path', text: p.path.length > 28 ? p.path.slice(0, 28) + '…' : p.path })
  return list
}

export default function UrlAnatomy({ parts, isExample }) {
  const [active, setActive] = useState('domain')
  const list = tokens(parts)
  const current = urlPartHelp[list.some((t) => t.key === active) ? active : 'domain']

  return (
    <div className="rounded-2xl border border-white/10 bg-plum-900/40 p-4 sm:p-5">
      <p className="text-sm font-medium text-white">
        {isExample ? 'How to read a web address' : 'How to read this address'}
      </p>
      <div className="mt-3 flex flex-wrap gap-1.5 font-mono text-[13px] sm:text-sm" role="group" aria-label="Parts of the web address">
        {list.map((t) => (
          <button
            key={t.key}
            type="button"
            onClick={() => setActive(t.key)}
            onMouseEnter={() => setActive(t.key)}
            aria-pressed={active === t.key}
            className={`rounded-md border px-2 py-1 transition ${tone[t.key]} ${active === t.key ? 'ring-2 ring-white/40 -translate-y-0.5' : 'opacity-80 hover:opacity-100'}`}
          >
            {t.text}
          </button>
        ))}
      </div>
      <p className="mt-3 min-h-[3.5rem] text-sm leading-relaxed text-mist/80" aria-live="polite">
        <span className="font-semibold text-white">{current.label}. </span>
        {current.text}
      </p>
    </div>
  )
}
