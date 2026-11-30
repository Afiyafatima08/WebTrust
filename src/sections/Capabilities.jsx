import { capabilities } from '../data/content.js'

export default function Capabilities() {
  return (
    <section aria-label="What the platform checks" className="border-y border-white/10 bg-plum-950/40">
      <ul className="container-page grid gap-px py-2 sm:grid-cols-2 lg:grid-cols-4">
        {capabilities.map(({ icon: Icon, title, text }) => (
          <li key={title} className="flex gap-4 px-1 py-6 lg:px-6 lg:first:pl-0">
            <span className="mt-0.5 grid h-10 w-10 shrink-0 place-items-center rounded-lg bg-aqua/10 text-aqua">
              <Icon size={20} aria-hidden="true" />
            </span>
            <div>
              <h3 className="text-base font-semibold">{title}</h3>
              <p className="mt-1 text-sm leading-relaxed text-mist/70">{text}</p>
            </div>
          </li>
        ))}
      </ul>
    </section>
  )
}
