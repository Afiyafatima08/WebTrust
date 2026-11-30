import { Check, Circle, Loader2 } from 'lucide-react'

const defaultStages = [
  'Checking URL structure',
  'Checking domain information',
  'Checking security signals',
  'Checking threat intelligence',
]

// `stage` is the index of the step in progress; earlier steps show as done.
// `stages` lists only the checks that actually run (the default is a demonstration).
export default function LoadingState({ stage = 0, stages = defaultStages }) {
  const progress = ((stage + 0.5) / stages.length) * 100
  return (
    <div className="rounded-2xl border border-white/10 bg-plum-900/60 p-6 sm:p-8" role="status" aria-live="polite">
      <div className="flex items-center gap-3">
        <Loader2 size={22} className="animate-spin text-aqua" aria-hidden="true" />
        <h2 className="text-xl font-semibold">Analyzing URL…</h2>
      </div>
      <div className="mt-5 h-1.5 overflow-hidden rounded-full bg-white/10" aria-hidden="true">
        <div
          className="h-full rounded-full bg-gradient-to-r from-aqua to-mint transition-[width] duration-700 ease-out"
          style={{ width: `${progress}%` }}
        />
      </div>
      <ul className="mt-6 space-y-3">
        {stages.map((label, i) => {
          const done = i < stage
          const active = i === stage
          return (
            <li key={label} className={`flex items-center gap-3 text-sm transition-colors ${done || active ? 'text-white' : 'text-mist/45'}`}>
              {done ? <Check size={18} className="text-mint" aria-hidden="true" />
                : active ? <Loader2 size={18} className="animate-spin text-aqua" aria-hidden="true" />
                : <Circle size={18} aria-hidden="true" />}
              {label}
              <span className="sr-only">{done ? ' (done)' : active ? ' (in progress)' : ' (waiting)'}</span>
            </li>
          )
        })}
      </ul>
    </div>
  )
}
