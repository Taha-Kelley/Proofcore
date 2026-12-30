import { useCallback, useEffect, useState, type ReactNode } from "react"
import {
  BadgeCheckIcon,
  BookOpenTextIcon,
  FilePlus2Icon,
  FolderKanbanIcon,
  LockIcon,
  PanelLeftCloseIcon,
  PanelLeftOpenIcon,
  SearchIcon,
  Settings2Icon,
} from "lucide-react"
import { Brand } from "@/components/brand"
import { CommandPalette } from "@/components/command-palette"
import { CopyButton } from "@/components/copy-button"
import { NetworkBadge } from "@/components/status-badges"
import { ThemeToggle } from "@/components/theme-toggle"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"
import { shortId } from "@/lib/format"
import type { AppStatus } from "@/lib/api"

export type NavScreen = "projects" | "register" | "verify" | "security" | "guide"

const NAV: { id: NavScreen; label: string; icon: typeof FolderKanbanIcon; key: string }[] = [
  { id: "projects", label: "Projects", icon: FolderKanbanIcon, key: "p" },
  { id: "register", label: "Register", icon: FilePlus2Icon, key: "r" },
  { id: "verify", label: "Verify", icon: BadgeCheckIcon, key: "v" },
  { id: "security", label: "Security", icon: Settings2Icon, key: "s" },
  { id: "guide", label: "Guide", icon: BookOpenTextIcon, key: "g" },
]

const PIN_KEY = "proofcore.sidebar-pinned"

interface AppShellProps {
  status: AppStatus
  screen: NavScreen
  onNavigate: (screen: NavScreen) => void
  onLock: () => void
  children: ReactNode
}

export function AppShell({ status, screen, onNavigate, onLock, children }: AppShellProps) {
  const fingerprint = status.fingerprint ?? ""
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [navHidden, setNavHidden] = useState(false)
  const [pinned, setPinned] = useState(() => {
    try {
      return localStorage.getItem(PIN_KEY) !== "0"
    } catch {
      return true
    }
  })

  const navigate = useCallback(
    (next: NavScreen) => {
      setNavHidden(false)
      onNavigate(next)
    },
    [onNavigate]
  )

  function togglePinned() {
    setPinned((current) => {
      const next = !current
      try {
        localStorage.setItem(PIN_KEY, next ? "1" : "0")
      } catch {
        // Storage can be unavailable; the preference stays for this session.
      }
      return next
    })
  }

  useEffect(() => {
    let lastY = window.scrollY
    let ticking = false
    function onScroll() {
      if (ticking) return
      ticking = true
      requestAnimationFrame(() => {
        ticking = false
        const y = window.scrollY
        const diff = y - lastY
        if (Math.abs(diff) < 6) return
        const nearBottom = window.innerHeight + y >= document.documentElement.scrollHeight - 24
        if (diff > 0 && y > 140 && !nearBottom) setNavHidden(true)
        else if (diff < 0 || y <= 140 || nearBottom) setNavHidden(false)
        lastY = y
      })
    }
    window.addEventListener("scroll", onScroll, { passive: true })
    return () => window.removeEventListener("scroll", onScroll)
  }, [])

  useEffect(() => {
    let lastG = 0
    function onKeyDown(event: KeyboardEvent) {
      const mod = event.metaKey || event.ctrlKey
      if (mod && event.key.toLowerCase() === "k") {
        event.preventDefault()
        setPaletteOpen((open) => !open)
        return
      }
      if (mod || event.altKey) return
      if (paletteOpen) return
      const target = event.target as HTMLElement | null
      if (
        target &&
        (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName))
      ) {
        return
      }
      const key = event.key.toLowerCase()
      if (key === "g") {
        lastG = Date.now()
        return
      }
      if (Date.now() - lastG < 1200) {
        const item = NAV.find((entry) => entry.key === key)
        if (item) {
          event.preventDefault()
          navigate(item.id)
          lastG = 0
        }
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [navigate, paletteOpen])

  const labelClass = pinned
    ? "opacity-100"
    : "opacity-0 group-hover/dock:opacity-100 group-focus-within/dock:opacity-100"
  const itemPad = pinned
    ? "px-2.5"
    : "px-[18px] group-hover/dock:px-2.5 group-focus-within/dock:px-2.5"

  return (
    <div className="app-canvas min-h-dvh text-foreground">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-full focus:bg-primary focus:px-3 focus:py-1.5 focus:text-sm focus:text-primary-foreground"
      >
        Skip to content
      </a>
      <div className="flex w-full gap-2.5 p-2.5 sm:gap-3 sm:p-3">
        <div
          className={cn(
            "relative hidden shrink-0 transition-[width] duration-200 ease-out lg:block",
            pinned ? "w-60" : "w-16"
          )}
        >
          <aside
            data-pinned={pinned}
            className={cn(
              "group/dock absolute top-0 left-0 z-40 flex h-[calc(100dvh-1.5rem)] flex-col overflow-hidden rounded-2xl border border-border/70 bg-gradient-to-b from-card/95 via-card/85 to-card/75 p-1.5 shadow-lg shadow-black/5 backdrop-blur-xl transition-[width,box-shadow] duration-200 ease-out hover:shadow-xl hover:shadow-black/10 focus-within:shadow-xl",
              pinned ? "w-60" : "w-16 hover:w-60 focus-within:w-60"
            )}
          >
            <div className="flex w-[228px] shrink-0 items-center justify-between gap-1 px-0.5 py-1.5">
              <Brand className="pl-2" labelClassName={cn("whitespace-nowrap transition-opacity duration-150", labelClass)} />
              <button
                type="button"
                onClick={(event) => {
                  togglePinned()
                  if (pinned) event.currentTarget.blur()
                }}
                aria-label={pinned ? "Unpin sidebar" : "Pin sidebar open"}
                aria-pressed={pinned}
                title={pinned ? "Unpin sidebar" : "Pin sidebar open"}
                className={cn(
                  "grid size-7 shrink-0 place-items-center rounded-lg text-muted-foreground transition-all outline-none hover:bg-muted hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/50",
                  labelClass
                )}
              >
                {pinned ? (
                  <PanelLeftCloseIcon className="size-4" />
                ) : (
                  <PanelLeftOpenIcon className="size-4" />
                )}
              </button>
            </div>
            <nav className="mt-1 flex w-[228px] flex-1 flex-col gap-0.5" aria-label="Main">
              {NAV.map((item) => {
                const active = screen === item.id
                const Icon = item.icon
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigate(item.id)}
                    aria-current={active ? "page" : undefined}
                    aria-label={item.label}
                    title={`${item.label} (G then ${item.key.toUpperCase()})`}
                    className={cn(
                      "relative flex h-9 w-full shrink-0 items-center gap-2.5 rounded-xl text-sm font-medium whitespace-nowrap transition-all outline-none focus-visible:ring-3 focus-visible:ring-ring/50",
                      itemPad,
                      active
                        ? "bg-primary/10 font-semibold text-primary shadow-sm shadow-primary/10 ring-1 ring-primary/20"
                        : "text-muted-foreground hover:bg-muted/60 hover:text-foreground"
                    )}
                  >
                    {active && (
                      <span
                        className="absolute top-1/2 left-0 h-4 w-0.5 -translate-y-1/2 rounded-full bg-primary"
                        aria-hidden
                      />
                    )}
                    <Icon className={cn("size-4 shrink-0", active && "stroke-[2.4]")} />
                    <span className={cn("transition-opacity duration-150", labelClass)}>
                      {item.label}
                    </span>
                    <kbd
                      className={cn(
                        "ml-auto rounded border border-border/70 bg-background/60 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground transition-opacity duration-150",
                        labelClass
                      )}
                    >
                      G {item.key.toUpperCase()}
                    </kbd>
                  </button>
                )
              })}
            </nav>
            <div className={cn("mt-2 w-[228px] shrink-0 space-y-2 transition-opacity duration-150", labelClass)}>
              <div className="rounded-xl bg-gradient-to-br from-muted/70 to-muted/30 p-2.5 ring-1 ring-border/60">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-muted-foreground">Your fingerprint</span>
                  <CopyButton value={fingerprint} label="Copy fingerprint" />
                </div>
                <p className="mt-1 font-mono text-xs break-all text-foreground">
                  {shortId(fingerprint, 16, 10)}
                </p>
              </div>
              <div className="flex items-center px-1.5">
                <NetworkBadge state={status.network_state} />
              </div>
              <p className="px-1.5 text-[10px] leading-relaxed text-muted-foreground/80">
                Local-first. No accounts, no servers.
              </p>
            </div>
          </aside>
        </div>

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-3 z-30 mb-3 flex h-12 w-full items-center justify-between gap-2 rounded-full border border-border/70 bg-card/75 px-2 shadow-sm backdrop-blur-xl sm:px-2.5">
            <div className="flex min-w-0 items-center gap-2">
              <button
                type="button"
                onClick={() => navigate("projects")}
                className="rounded-full outline-none focus-visible:ring-3 focus-visible:ring-ring/50 lg:hidden"
                aria-label="ProofCore home"
              >
                <Brand />
              </button>
              <span className="hidden items-center gap-1.5 pl-2 text-xs font-medium text-muted-foreground lg:inline-flex">
                <span className="size-1.5 rounded-full bg-primary" aria-hidden />
                Vault unlocked
              </span>
            </div>
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                aria-label="Open command palette"
                title="Command palette (Ctrl+K)"
                className="mr-1 hidden h-8 items-center gap-2 rounded-full border border-border/70 bg-background/60 px-3 text-xs text-muted-foreground transition-colors outline-none hover:border-primary/30 hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/50 md:inline-flex"
              >
                <SearchIcon className="size-3.5" />
                <span>Jump to…</span>
                <kbd className="ml-1.5 rounded border border-border bg-muted px-1.5 py-0.5 font-mono text-[10px]">
                  Ctrl K
                </kbd>
              </button>
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                onClick={() => setPaletteOpen(true)}
                aria-label="Open command palette"
                className="md:hidden"
              >
                <SearchIcon />
              </Button>
              <NetworkBadge state={status.network_state} className="mr-1 hidden sm:inline-flex" />
              <ThemeToggle />
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={onLock}
                aria-label="Lock vault"
                className="px-2.5"
              >
                <LockIcon />
                <span className="hidden sm:inline">Lock</span>
              </Button>
            </div>
          </header>

          <main id="main-content" className="w-full flex-1 pb-24 lg:pb-2">
            <div key={screen} className="animate-in fade-in-0 duration-200 motion-reduce:animate-none">
              {children}
            </div>
          </main>
        </div>
      </div>

      <nav
        className={cn(
          "fixed inset-x-0 bottom-0 z-40 flex justify-center px-3 pb-[max(env(safe-area-inset-bottom),0.5rem)] transition-all duration-200 ease-out lg:hidden",
          navHidden ? "pointer-events-none translate-y-6 opacity-0" : "translate-y-0 opacity-100"
        )}
        aria-label="Main"
      >
        <div className="flex items-center gap-0.5 rounded-full border border-border/70 bg-card/90 p-1 shadow-lg shadow-black/10 backdrop-blur-xl">
          {NAV.map((item) => {
            const active = screen === item.id
            const Icon = item.icon
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate(item.id)}
                aria-current={active ? "page" : undefined}
                aria-label={item.label}
                className={cn(
                  "flex h-10 items-center gap-1.5 rounded-full text-[11px] font-medium transition-all outline-none focus-visible:ring-3 focus-visible:ring-ring/50",
                  active
                    ? "bg-primary/10 px-3.5 text-primary ring-1 ring-primary/20"
                    : "w-10 justify-center text-muted-foreground hover:bg-muted/60 hover:text-foreground"
                )}
              >
                <Icon className={cn("size-[18px] shrink-0", active && "stroke-[2.4]")} />
                <span className={active ? "inline" : "sr-only"}>{item.label}</span>
              </button>
            )
          })}
        </div>
      </nav>

      <CommandPalette
        open={paletteOpen}
        onOpenChange={setPaletteOpen}
        onNavigate={navigate}
        onLock={onLock}
      />
    </div>
  )
}
