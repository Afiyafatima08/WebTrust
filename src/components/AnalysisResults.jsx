import { Check, CircleDashed, Info } from 'lucide-react'
import IndicatorCard, { severityStyle } from './IndicatorCard.jsx'
import DomainIntelligence from './DomainIntelligence.jsx'
import TlsCertificate from './TlsCertificate.jsx'
import ThreatIntelligence from './ThreatIntelligence.jsx'
import { notPerformedLabel, performedLabel, summarizeCoverage } from '../utils/coverage.js'

const toneClass = { good: 'text-mint', info: 'text-aqua', warn: 'text-amberx' }
const formatValue = (v) => (typeof v === 'boolean' ? (v ? 'Yes' : 'No') : String(v))

// Renders the backend response as-is. Nothing here is computed or invented:
// no score, no verdict, only what the API returned.
export default function AnalysisResults({ data, onReset }) {
  const { summary, indicators, observations, coverage } = data
  const notice = summarizeCoverage(coverage)
  const counts = ['high', 'medium', 'low', 'info'].filter((s) => summary.bySeverity?.[s] > 0)

  return (
    <div className="space-y-8">
      <div role="note" className="flex gap-3 rounded-2xl border border-aqua/30 bg-aqua/5 p-5">
        <Info size={20} className="mt-0.5 shrink-0 text-aqua" aria-hidden="true" />
        <div className="text-sm leading-relaxed">
          <p className="font-semibold text-white">{notice.title}</p>
          {notice.lines.map((line) => (
            <p key={line} className="mt-1 text-mist/80">{line}</p>
          ))}
          <p className="mt-1 text-mist/80">
            Checks marked “not implemented” below have not been run, and nothing here says whether the site is safe.
          </p>
        </div>
      </div>

      <section aria-labelledby="summary-heading">
        <h2 id="summary-heading" className="text-xl font-semibold">Summary</h2>
        <p className="mt-2 text-lg text-white">
          {summary.indicatorsFound === 0
            ? 'No indicators were found in the address structure.'
            : `${summary.indicatorsFound} ${summary.indicatorsFound === 1 ? 'indicator' : 'indicators'} found in the address structure.`}
        </p>
        {counts.length > 0 && (
          <ul className="mt-3 flex flex-wrap gap-2">
            {counts.map((s) => (
              <li key={s} className={`rounded-md border px-2.5 py-1 text-sm font-medium ${severityStyle[s].badge}`}>
                {summary.bySeverity[s]} {severityStyle[s].label.toLowerCase()}
              </li>
            ))}
          </ul>
        )}
        <p className="mt-3 text-sm leading-relaxed text-mist/70">{summary.note}</p>
      </section>

      {indicators.length > 0 && (
        <section aria-labelledby="indicators-heading">
          <h2 id="indicators-heading" className="text-xl font-semibold">Indicators</h2>
          <p className="mt-1 text-sm text-mist/70">Patterns that are sometimes seen in misleading links. They are not proof that a site is malicious.</p>
          <ul className="mt-4 space-y-3">
            {indicators.map((ind) => (
              <IndicatorCard key={ind.id} indicator={ind} defaultOpen={ind.severity === 'high'} />
            ))}
          </ul>
        </section>
      )}

      <DomainIntelligence data={data.domainIntelligence} />

      <TlsCertificate data={data.tlsIntelligence} />

      <ThreatIntelligence data={data.threatIntelligence} />

      <section aria-labelledby="observations-heading">
        <h2 id="observations-heading" className="text-xl font-semibold">What the address contains</h2>
        <dl className="mt-4 grid gap-px overflow-hidden rounded-2xl border border-white/10 bg-white/10 sm:grid-cols-2">
          {observations.map((o) => (
            <div key={o.id} className="bg-plum-900/80 p-4">
              <dt className="text-xs text-mist/60">{o.label}</dt>
              <dd className="mt-1 break-all font-mono text-sm text-white">{formatValue(o.value)}</dd>
            </div>
          ))}
        </dl>
      </section>

      <section aria-labelledby="coverage-heading">
        <h2 id="coverage-heading" className="text-xl font-semibold">What was checked</h2>
        <ul className="mt-4 divide-y divide-white/10 rounded-2xl border border-white/10 bg-plum-900/50">
          {coverage.performed.map((c) => {
            const outcome = performedLabel(c)
            return (
              <li key={c.id} className="flex items-center gap-3 p-4 text-sm">
                <Check size={18} className="shrink-0 text-mint" aria-hidden="true" />
                <span className="font-medium text-white">{c.label}</span>
                <span className={`ml-auto text-right ${toneClass[outcome.tone]}`}>{outcome.text}</span>
              </li>
            )
          })}
          {coverage.notPerformed.map((c) => (
            <li key={c.id} className="flex items-center gap-3 p-4 text-sm">
              <CircleDashed size={18} className="shrink-0 text-mist/50" aria-hidden="true" />
              <span className="text-mist/80">{c.label}</span>
              <span className="ml-auto text-right text-mist/55">{notPerformedLabel(c)}</span>
            </li>
          ))}
        </ul>
      </section>

      <div className="flex flex-col gap-4 border-t border-white/10 pt-6 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-sm text-mist/60">
          Analysis completed {new Date(data.analyzedAt).toLocaleString()}.{' '}
          {data.websiteContacted
            ? `The website’s server was contacted for the certificate check${data.pageContentFetched === false ? '; no web page was requested' : ''}.`
            : 'The website itself was not contacted.'}
        </p>
        <button onClick={onReset} className="btn-primary sm:shrink-0">Analyze another website</button>
      </div>
    </div>
  )
}
