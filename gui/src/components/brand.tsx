import { ShieldCheckIcon } from "lucide-react"
import { cn } from "@/lib/utils"

export function Brand({
  compact = false,
  className,
  labelClassName,
}: {
  compact?: boolean
  className?: string
  labelClassName?: string
}) {
  return (
    <span className={cn("inline-flex items-center gap-2", className)}>
      <span className="grid size-8 shrink-0 place-items-center rounded-xl bg-gradient-to-br from-primary via-primary to-primary/70 text-primary-foreground shadow-md shadow-primary/25 ring-1 ring-primary/40 ring-inset">
        <ShieldCheckIcon className="size-[18px]" />
      </span>
      {!compact && (
        <span className={cn("text-[15px] leading-none font-semibold tracking-tight", labelClassName)}>
          ProofCore
        </span>
      )}
    </span>
  )
}
