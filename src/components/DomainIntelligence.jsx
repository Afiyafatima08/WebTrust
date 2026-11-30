import { describeDomainIntel } from '../utils/domainIntel.js'

const tones = {
  good: 'border-mint/40 bg-mint/10 text-mint',
  info: 'border-aqua/40 bg-aqua/10 text-aqua',
  warn: 'border-amberx/40 bg-amberx/10 text-amberx',
  neutral: 'border-white/20 bg-white/5 text-mist',
}

// Shows registration data exactly as returned by the API. It is background
// information, not a verdict: nothing here affects indicators or any score.
export default function DomainIntelligence({ data }) {
  const v = describeDomainIntel(data)
  if (!v) return null
  const rows = [
    { label: 'Domain', value: v.domain, missing: 'Not determined' },
    { label: 'Registered', value: v.registered, missing: 'Unavailable' },
    { label: 'Domain age', value: v.age, missing: 'Unavailable' },
    { label: 'Registry', value: v.registry, missing: 'Not contacted' },
    { label: 'Checked', value: v.checkedAt, missing: 'Unavailable' },
  ]
  return (
    <section aria-labelledby="domain-heading">
      <h2 id="domain-heading" className="text-xl font-semibold">Domain registration</h2>
      <div className="mt-4 overflow-hidden rounded-2xl border border-white/10 bg-plum-900/60">
        <div className="flex flex-wrap items-center gap-3 p-5">
          <span className={`shrink-0 rounded-md border px-2 py-0.5 text-xs font-semibold ${tones[v.tone]}`}>{v.label}</span>
          <p className="font-display text-lg font-semibold leading-snug text-white">{v.headline}</p>
        </div>
        <dl className="grid gap-px border-t border-white/10 bg-white/10 sm:grid-cols-2">
          {rows.map((r) => (
            <div key={r.label} className="bg-plum-900/80 p-4">
              <dt className="text-xs text-mist/60">{r.label}</dt>
              <dd className={`mt-1 break-words text-sm ${r.value ? 'font-mono text-white' : 'text-mist/50'}`}>{r.value ?? r.missing}</dd>
            </div>
          ))}
        </dl>
        {v.explanation && (
          <p className="border-t border-white/10 p-5 text-sm leading-relaxed text-mist/80">{v.explanation}</p>
        )}
      </div>
    </section>
  )
}
