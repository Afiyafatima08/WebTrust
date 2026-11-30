import { describeThreatIntel } from '../utils/threatIntel.js'

const tones = {
  info: 'border-aqua/40 bg-aqua/10 text-aqua',
  warn: 'border-amberx/40 bg-amberx/10 text-amberx',
  neutral: 'border-white/20 bg-white/5 text-mist',
}

function Rows({ rows }) {
  return (
    <dl className="mt-4 grid gap-px border-t border-white/10 bg-white/10 sm:grid-cols-2">
      {rows.map((r) => (
        <div key={r.label} className={`bg-plum-900/80 p-4 ${r.wide ? 'sm:col-span-2' : ''}`}>
          <dt className="text-xs text-mist/60">{r.label}</dt>
          <dd className={`mt-1 break-words text-sm ${r.muted ? 'text-mist/50' : 'font-mono text-white'}`}>{r.value}</dd>
        </div>
      ))}
    </dl>
  )
}

// Shows VirusTotal's existing reports exactly as returned: domain and URL kept apart, counts exactly as supplied.
// It adds no indicator, score or verdict; a report with zero detections is not a statement that a site is safe.
export default function ThreatIntelligence({ data }) {
  const v = describeThreatIntel(data)
  if (!v) return null
  return (
    <section aria-labelledby="threat-heading">
      <h2 id="threat-heading" className="text-xl font-semibold">Threat intelligence</h2>
      <div className="mt-4 overflow-hidden rounded-2xl border border-white/10 bg-plum-900/60">
        <div className="flex flex-wrap items-center gap-3 p-5">
          <span className={`shrink-0 rounded-md border px-2 py-0.5 text-xs font-semibold ${tones[v.tone]}`}>{v.label}</span>
          <p className="font-display text-lg font-semibold leading-snug text-white">{v.headline}</p>
        </div>
        {v.explanation && <p className="px-5 pb-5 text-sm leading-relaxed text-mist/80">{v.explanation}</p>}

        {v.reports.map((r) => (
          <div key={r.kind} className="border-t border-white/10 pt-5" role="group" aria-labelledby={`threat-${r.kind}-heading`}>
            <div className="flex flex-wrap items-center gap-3 px-5">
              <h3 id={`threat-${r.kind}-heading`} className="font-display text-base font-semibold text-white">{r.title}</h3>
              <span className={`shrink-0 rounded-md border px-2 py-0.5 text-xs font-semibold ${tones[r.tone]}`}>{r.label}</span>
            </div>
            <p className="mt-1 px-5 text-xs text-mist/60">{r.caption}</p>
            {r.explanation && <p className="px-5 pt-3 text-sm leading-relaxed text-mist/80">{r.explanation}</p>}
            {r.rows.length > 0 ? <Rows rows={r.rows} /> : <div className="pb-5" />}
            {r.showReputationNote && (
              <p className="border-t border-white/10 px-5 py-3 text-xs leading-relaxed text-mist/60">
                Community reputation is a value reported by VirusTotal’s community. It is not a WebTrust AI score.
              </p>
            )}
          </div>
        ))}

        <div className="space-y-2 border-t border-white/10 p-5 text-sm leading-relaxed text-mist/70">
          <p>{v.privacy.intro}</p>
          <p>{v.privacy.sharing}</p>
          <p>{v.privacy.note}</p>
        </div>
      </div>
    </section>
  )
}
