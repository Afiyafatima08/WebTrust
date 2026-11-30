import { ShieldAlert } from 'lucide-react'

export default function ErrorState({ title, text, primary, secondary }) {
  return (
    <div role="alert" className="rounded-2xl border border-amberx/30 bg-plum-900/60 p-6 sm:p-8">
      <span className="grid h-12 w-12 place-items-center rounded-xl bg-amberx/10 text-amberx">
        <ShieldAlert size={24} aria-hidden="true" />
      </span>
      <h2 className="mt-5 text-xl font-semibold">{title}</h2>
      <p className="mt-2 max-w-lg leading-relaxed text-mist/80">{text}</p>
      <div className="mt-6 flex flex-wrap gap-3">
        <button onClick={primary.onClick} className="btn-primary">{primary.label}</button>
        {secondary && (
          <button
            onClick={secondary.onClick}
            className="rounded-xl border border-white/20 px-5 py-3 text-sm font-semibold text-white transition hover:border-aqua/60 hover:bg-white/5"
          >
            {secondary.label}
          </button>
        )}
      </div>
    </div>
  )
}
