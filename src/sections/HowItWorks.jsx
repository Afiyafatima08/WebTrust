import { steps } from '../data/content.js'

export default function HowItWorks() {
  return (
    <section id="how-it-works" className="container-page py-20 sm:py-28">
      <h2 className="max-w-2xl text-3xl font-bold sm:text-4xl">From a link you're unsure about to a clear answer</h2>
      <ol className="mt-12 grid gap-6 md:grid-cols-3">
        {steps.map(({ icon: Icon, title, text }, i) => (
          <li
            key={title}
            className="group relative rounded-2xl border border-white/10 bg-gradient-to-b from-plum-800/70 to-plum-900/60 p-6 transition duration-300 hover:border-aqua/40 md:[&:nth-child(2)]:mt-8 md:[&:nth-child(3)]:mt-16"
          >
            <div className="flex items-center justify-between">
              <span className="grid h-12 w-12 place-items-center rounded-xl bg-navy-800 text-mint transition group-hover:shadow-[0_0_24px_-4px_rgba(61,220,151,.6)]">
                <Icon size={22} aria-hidden="true" />
              </span>
              <span className="font-display text-sm text-mist/50">Step {i + 1}</span>
            </div>
            <h3 className="mt-6 text-xl font-semibold">{title}</h3>
            <p className="mt-2 leading-relaxed text-mist/75">{text}</p>
          </li>
        ))}
      </ol>
    </section>
  )
}
