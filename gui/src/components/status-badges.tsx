import { CircleDotIcon, ClockIcon, ShieldCheckIcon } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { cn } from "@/lib/utils"
import type { Evidence, NetworkStateName } from "@/lib/api"

export function EvidenceBadge({ evidence, className }: { evidence: Evidence; className?: string }) {
  if (evidence === "anchored") {
    return (
      <Badge
        variant="outline"
        className={cn("border-primary/35 bg-primary/10 text-primary", className)}
      >
        <ShieldCheckIcon />
        Proven
      </Badge>
    )
  }
  if (evidence === "pending") {
    return (
      <Badge
        variant="outline"
        className={cn(
          "border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300",
          className
        )}
      >
        <ClockIcon />
        Waiting for Bitcoin
      </Badge>
    )
  }
  return (
    <Badge variant="secondary" className={className}>
      <CircleDotIcon />
      Local only
    </Badge>
  )
}

const NETWORK_LABEL: Record<NetworkStateName, string> = {
  normal: "Network OK",
  offline: "Offline",
  suspended: "Registration suspended",
  migrated: "Migrated",
}

const NETWORK_DOT: Record<NetworkStateName, string> = {
  normal: "bg-primary",
  offline: "bg-amber-500",
  suspended: "bg-destructive",
  migrated: "bg-sky-500",
}

export function NetworkBadge({
  state,
  className,
}: {
  state: NetworkStateName | null | undefined
  className?: string
}) {
  if (!state) return null
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border border-border bg-background/70 px-2 py-0.5 text-xs font-medium text-muted-foreground",
        className
      )}
    >
      <span className={cn("size-1.5 rounded-full", NETWORK_DOT[state])} aria-hidden />
      {NETWORK_LABEL[state]}
    </span>
  )
}

export function networkLabel(state: NetworkStateName | null | undefined): string {
  return state ? NETWORK_LABEL[state] : ""
}
