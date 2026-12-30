import { formatLocal, formatUtc } from "@/lib/format"

/** Gregorian local time with UTC beside it, as required across the app. */
export function DateBoth({
  unix,
  className,
  fallback = "—",
}: {
  unix: number | null | undefined
  className?: string
  fallback?: string
}) {
  if (!unix) return <span className={className}>{fallback}</span>
  return (
    <span className={className}>
      <span>{formatLocal(unix)}</span>{" "}
      <span className="text-muted-foreground">({formatUtc(unix)})</span>
    </span>
  )
}
