import { Globe, ArrowRight, CircleAlert } from 'lucide-react'

const messages = {
  empty: 'Enter a website address to get started.',
  invalid: "That doesn't look like a website address. Try something like example.com.",
  failed: "We couldn't complete the analysis. Check your connection and try again.",
}

export default function UrlForm({ value, onChange, onSubmit, error }) {
  return (
    <form
      onSubmit={(e) => { e.preventDefault(); onSubmit() }}
      noValidate
      id="analyze"
      className="w-full"
    >
      <label htmlFor="url-input" className="sr-only">Website address</label>
      <div
        className={`flex flex-col gap-2 rounded-2xl border bg-plum-900/80 p-2 transition sm:flex-row sm:items-center
        focus-within:border-aqua/70 focus-within:shadow-[0_0_0_4px_rgba(45,212,230,.12),0_0_40px_-8px_rgba(45,212,230,.45)]
        ${error ? 'border-amberx/70' : 'border-white/15'}`}
      >
        <div className="flex flex-1 items-center gap-3 px-3">
          <Globe size={18} className="shrink-0 text-aqua" aria-hidden="true" />
          <input
            id="url-input"
            type="text"
            inputMode="url"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck="false"
            value={value}
            onChange={(e) => onChange(e.target.value)}
            placeholder="https://example.com"
            aria-invalid={Boolean(error)}
            aria-describedby={error ? 'url-error' : undefined}
            className="w-full bg-transparent py-3 font-mono text-[15px] text-white placeholder:text-mist/40 focus:outline-none"
          />
        </div>
        <button type="submit" className="btn-primary sm:shrink-0">
          Analyze Website <ArrowRight size={16} aria-hidden="true" />
        </button>
      </div>
      {error && (
        <p id="url-error" role="alert" className="mt-3 flex items-start gap-2 text-sm text-amberx">
          <CircleAlert size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
          {messages[error]}
        </p>
      )}
    </form>
  )
}
