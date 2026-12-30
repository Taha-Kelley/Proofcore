import type { ReactNode } from "react"

export function PageHeader({
  title,
  description,
  actions,
  eyebrow,
}: {
  title: string
  description?: ReactNode
  actions?: ReactNode
  eyebrow?: string
}) {
  return (
    <div className="mb-4 flex flex-col items-center gap-1 text-center">
      {eyebrow && (
        <div className="text-xs font-medium tracking-wide text-primary uppercase">{eyebrow}</div>
      )}
      <h1 className="bg-gradient-to-b from-foreground via-foreground to-foreground/65 bg-clip-text text-xl font-semibold tracking-tight text-transparent sm:text-2xl">{title}</h1>
      {description && (
        <p className="max-w-lg text-[13px] leading-relaxed text-muted-foreground">{description}</p>
      )}
      {actions && <div className="mt-1.5 flex flex-wrap items-center justify-center gap-2">{actions}</div>}
    </div>
  )
}
