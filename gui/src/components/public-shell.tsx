import type { ReactNode } from "react"
import { ArrowLeftIcon } from "lucide-react"
import { Brand } from "@/components/brand"
import { ThemeToggle } from "@/components/theme-toggle"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"

export function PublicShell({
  children,
  width = "max-w-md",
  onBack,
  backLabel = "Back",
  center = false,
}: {
  children: ReactNode
  width?: string
  onBack?: () => void
  backLabel?: string
  center?: boolean
}) {
  return (
    <div className="app-canvas flex min-h-dvh flex-col text-foreground">
      <div className="px-3 pt-3 sm:px-4 sm:pt-4">
        <header className="flex w-full items-center justify-between gap-2">
          <Brand />
          <div className="flex items-center gap-1 rounded-full border border-border/70 bg-card/80 p-0.5 shadow-xs backdrop-blur">
            {onBack && (
              <Button type="button" variant="ghost" size="sm" onClick={onBack}>
                <ArrowLeftIcon />
                {backLabel}
              </Button>
            )}
            <ThemeToggle />
          </div>
        </header>
      </div>
      <main
        className={cn(
          "mx-auto flex w-full flex-1 flex-col px-3 pt-4 pb-8 sm:px-4",
          center && "justify-center",
          width
        )}
      >
        {children}
      </main>
    </div>
  )
}
