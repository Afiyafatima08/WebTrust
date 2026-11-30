import { describeTlsIntel } from '../utils/tlsIntel.js'

const tones = {
  good: 'border-mint/40 bg-mint/10 text-mint',
  warn: 'border-amberx/40 bg-amberx/10 text-amberx',
  neutral: 'border-white/20 bg-white/5 text-mist',
}

// Shows certificate facts exactly as returned by the API. Background information only:
// it adds no indicator, score or verdict, and a valid certificate is not a statement that a site is safe.
export default function TlsCertificate({ data }) {
  const v = describeTlsIntel(data)
  if (!v) return null
  return (
    <section aria-labelledby="tls-heading">
      <h2 id="tls-heading" className="text-xl font-semibold">SSL/TLS certificate</h2>
      <div className="mt-4 overflow-hidden rounded-2xl border border-white/10 bg-plum-900/60">
        <div className="flex flex-wrap items-center gap-3 p-5">
          <span className={`shrink-0 rounded-md border px-2 py-0.5 text-xs font-semibold ${tones[v.tone]}`}>{v.label}</span>
          <p className="font-display text-lg font-semibold leading-snug text-white">{v.headline}</p>
        </div>
        <dl className="grid gap-px border-t border-white/10 bg-white/10 sm:grid-cols-2">
          {v.rows.map((r) => (
            <div key={r.label} className={`bg-plum-900/80 p-4 ${r.wide ? 'sm:col-span-2' : ''}`}>
              <dt className="text-xs text-mist/60">{r.label}</dt>
              <dd className={`mt-1 break-words text-sm ${r.muted ? 'text-mist/50' : 'font-mono text-white'}`}>{r.value}</dd>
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
