import { useState } from 'react'
import { ChevronDown } from 'lucide-react'

// Severity is how strongly a pattern is associated with misleading links.
// It is not a verdict about the website.
export const severityStyle = {
  high: { label: 'High', badge: 'border-red-400/40 bg-red-400/10 text-red-300' },
  medium: { label: 'Medium', badge: 'border-amberx/40 bg-amberx/10 text-amberx' },
  low: { label: 'Low', badge: 'border-aqua/40 bg-aqua/10 text-aqua' },
  info: { label: 'Info', badge: 'border-white/20 bg-white/5 text-mist' },
}

export default function IndicatorCard({ indicator, defaultOpen = false }) {
  const [open, setOpen] = useState(defaultOpen)
  const style = severityStyle[indicator.severity] ?? severityStyle.info
  const panelId = `indicator-${indicator.id}`
  return (
    <li className="rounded-2xl border border-white/10 bg-plum-900/60 transition duration-300 hover:border-white/20">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        aria-controls={panelId}
        className="flex w-full items-start gap-3 p-5 text-left"
      >
        <span className={`mt-1 shrink-0 rounded-md border px-2 py-0.5 text-xs font-semibold ${style.badge}`}>{style.label}</span>
        <span className="min-w-0 flex-1">
          <span className="block font-display text-lg font-semibold leading-snug text-white">{indicator.title}</span>
          <span className="mt-1 block text-sm leading-relaxed text-mist/75">{indicator.whatWasFound}</span>
        </span>
        <ChevronDown size={18} aria-hidden="true" className={`mt-1.5 shrink-0 text-mist/60 transition-transform ${open ? 'rotate-180' : ''}`} />
      </button>
      {open && (
        <div id={panelId} className="space-y-4 border-t border-white/10 px-5 pb-5 pt-4 text-sm leading-relaxed">
          <div>
            <p className="font-semibold text-white">Why it matters</p>
            <p className="mt-1 text-mist/80">{indicator.whyItMatters}</p>
          </div>
          <div>
            <p className="font-semibold text-white">What you can do</p>
            <p className="mt-1 text-mist/80">{indicator.whatToDo}</p>
          </div>
          {indicator.evidence?.length > 0 && (
            <div>
              <p className="font-semibold text-white">Evidence from the address</p>
              <ul className="mt-2 flex flex-wrap gap-1.5 font-mono text-xs">
                {indicator.evidence.map((e, i) => (
                  <li key={i} className="break-all rounded-md border border-white/15 bg-white/5 px-2 py-1 text-aqua">{e}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </li>
  )
}
