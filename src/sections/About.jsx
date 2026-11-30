import { answers } from '../data/content.js'

export default function About() {
  return (
    <section id="about" className="container-page py-20 sm:py-28">
      <div className="grid gap-12 lg:grid-cols-2 lg:items-center">
        <div>
          <h2 className="text-3xl font-bold sm:text-4xl">Security you can understand</h2>
          <p className="mt-4 max-w-lg leading-relaxed text-mist/80">
            WebTrust AI is an AI-assisted web security and trust analysis platform designed to make website security understandable to everyone. It is a college project in active development.
          </p>
        </div>
        <ul className="divide-y divide-white/10 rounded-2xl border border-white/10 bg-plum-900/50">
          {answers.map(({ icon: Icon, q, a }) => (
            <li key={q} className="flex items-center gap-4 p-5">
              <Icon size={20} className="shrink-0 text-mint" aria-hidden="true" />
              <div>
                <p className="font-display text-lg font-semibold text-white">{q}</p>
                <p className="text-sm text-mist/70">{a}</p>
              </div>
            </li>
          ))}
        </ul>
      </div>
    </section>
  )
}
