import { useEffect, useMemo, useRef, useState } from "react"
import {
  BadgeCheckIcon,
  BookOpenTextIcon,
  FilePlus2Icon,
  FolderKanbanIcon,
  LockIcon,
  MonitorIcon,
  MoonIcon,
  SearchIcon,
  Settings2Icon,
  SunIcon,
} from "lucide-react"
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog"
import { useTheme } from "@/components/theme-provider"
import { cn } from "@/lib/utils"
import type { NavScreen } from "@/components/app-shell"

interface Command {
  id: string
  group: "Navigate" | "Actions"
  label: string
  hint?: string
  keywords: string
  icon: typeof FolderKanbanIcon
  shortcut?: string
  run: () => void
}

const GROUPS: Command["group"][] = ["Navigate", "Actions"]

export function CommandPalette({
  open,
  onOpenChange,
  onNavigate,
  onLock,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onNavigate: (screen: NavScreen) => void
  onLock: () => void
}) {
  const { theme, setTheme } = useTheme()
  const [query, setQuery] = useState("")
  const [active, setActive] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLDivElement>(null)

  const commands = useMemo<Command[]>(
    () => [
      {
        id: "nav-projects",
        group: "Navigate",
        label: "Projects",
        hint: "Versions registered on this device",
        keywords: "projects home versions list",
        icon: FolderKanbanIcon,
        shortcut: "G P",
        run: () => onNavigate("projects"),
      },
      {
        id: "nav-register",
        group: "Navigate",
        label: "Register files",
        hint: "Timestamp a new version of a project",
        keywords: "register files folder new add timestamp",
        icon: FilePlus2Icon,
        shortcut: "G R",
        run: () => onNavigate("register"),
      },
      {
        id: "nav-verify",
        group: "Navigate",
        label: "Verify a bundle",
        hint: "Check a proof someone sent you",
        keywords: "verify bundle check proof verdict",
        icon: BadgeCheckIcon,
        shortcut: "G V",
        run: () => onNavigate("verify"),
      },
      {
        id: "nav-security",
        group: "Navigate",
        label: "Security & backup",
        hint: "Fingerprint, devices, calendars, explorers",
        keywords: "security backup devices fingerprint calendars explorers settings",
        icon: Settings2Icon,
        shortcut: "G S",
        run: () => onNavigate("security"),
      },
      {
        id: "nav-guide",
        group: "Navigate",
        label: "Guide",
        hint: "How ProofCore works, step by step",
        keywords: "guide help tutorial how it works faq",
        icon: BookOpenTextIcon,
        shortcut: "G G",
        run: () => onNavigate("guide"),
      },
      {
        id: "act-theme",
        group: "Actions",
        label: `Switch theme (currently ${theme})`,
        hint: "Light, dark, or follow the system",
        keywords: "theme appearance dark light system toggle",
        icon: theme === "dark" ? MoonIcon : theme === "light" ? SunIcon : MonitorIcon,
        run: () => setTheme(theme === "light" ? "dark" : theme === "dark" ? "system" : "light"),
      },
      {
        id: "act-lock",
        group: "Actions",
        label: "Lock vault",
        hint: "Requires your passphrase to reopen",
        keywords: "lock sign out secure leave",
        icon: LockIcon,
        run: onLock,
      },
    ],
    [onNavigate, onLock, theme, setTheme]
  )

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return commands
    const tokens = q.split(/\s+/)
    return commands.filter((command) =>
      tokens.every((token) =>
        `${command.label} ${command.hint ?? ""} ${command.keywords}`.toLowerCase().includes(token)
      )
    )
  }, [commands, query])

  useEffect(() => {
    if (!open) return
    const frame = requestAnimationFrame(() => inputRef.current?.focus())
    return () => cancelAnimationFrame(frame)
  }, [open])

  function handleOpenChange(next: boolean) {
    if (!next) {
      setQuery("")
      setActive(0)
    }
    onOpenChange(next)
  }

  useEffect(() => {
    const el = listRef.current?.querySelector<HTMLElement>(`[data-index="${active}"]`)
    el?.scrollIntoView({ block: "nearest" })
  }, [active])

  function execute(command: Command | undefined) {
    if (!command) return
    onOpenChange(false)
    command.run()
  }

  function handleKeyDown(event: React.KeyboardEvent<HTMLInputElement>) {
    if (event.key === "ArrowDown") {
      event.preventDefault()
      setActive((index) => (filtered.length ? (index + 1) % filtered.length : 0))
    } else if (event.key === "ArrowUp") {
      event.preventDefault()
      setActive((index) => (filtered.length ? (index - 1 + filtered.length) % filtered.length : 0))
    } else if (event.key === "Enter") {
      event.preventDefault()
      execute(filtered[active])
    }
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent
        showCloseButton={false}
        className="top-[14%] translate-y-0 gap-0 overflow-hidden rounded-2xl p-0 shadow-2xl shadow-black/10 sm:max-w-lg"
      >
        <DialogTitle className="sr-only">Command palette</DialogTitle>
        <div className="flex items-center gap-2 border-b px-3.5">
          <SearchIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(event) => {
              setQuery(event.target.value)
              setActive(0)
            }}
            onKeyDown={handleKeyDown}
            placeholder="Search screens and actions…"
            role="combobox"
            aria-label="Search commands"
            aria-expanded="true"
            aria-controls="command-list"
            aria-autocomplete="list"
            aria-activedescendant={filtered[active] ? `command-${active}` : undefined}
            className="h-12 min-w-0 flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground"
            autoComplete="off"
            spellCheck={false}
          />
          <kbd className="rounded border border-border bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
            Esc
          </kbd>
        </div>
        <div
          ref={listRef}
          id="command-list"
          role="listbox"
          aria-label="Commands"
          className="max-h-80 overflow-y-auto p-1.5"
        >
          {filtered.length === 0 ? (
            <p className="px-3 py-8 text-center text-sm text-muted-foreground">
              No matching commands.
            </p>
          ) : (
            GROUPS.map((group) => {
              const items = filtered.filter((command) => command.group === group)
              if (items.length === 0) return null
              return (
                <div key={group} className="mb-1 last:mb-0">
                  <div className="px-2.5 pt-2 pb-1 text-[11px] font-medium tracking-wide text-muted-foreground uppercase">
                    {group}
                  </div>
                  {items.map((command) => {
                    const index = filtered.indexOf(command)
                    const isActive = index === active
                    const Icon = command.icon
                    return (
                      <button
                        key={command.id}
                        id={`command-${index}`}
                        type="button"
                        role="option"
                        aria-selected={isActive}
                        tabIndex={-1}
                        data-index={index}
                        onMouseMove={() => setActive(index)}
                        onClick={() => execute(command)}
                        className={cn(
                          "flex w-full items-center gap-2.5 rounded-xl px-2.5 py-2 text-left text-sm transition-colors outline-none",
                          isActive
                            ? "bg-primary/10 text-foreground ring-1 ring-primary/20"
                            : "text-muted-foreground"
                        )}
                      >
                        <span
                          className={cn(
                            "grid size-7 shrink-0 place-items-center rounded-lg",
                            isActive
                              ? "bg-primary text-primary-foreground shadow-sm shadow-primary/25"
                              : "bg-muted text-muted-foreground"
                          )}
                        >
                          <Icon className="size-3.5" />
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block truncate font-medium text-foreground">
                            {command.label}
                          </span>
                          {command.hint && (
                            <span className="block truncate text-xs text-muted-foreground">
                              {command.hint}
                            </span>
                          )}
                        </span>
                        {command.shortcut && (
                          <kbd className="shrink-0 rounded border border-border bg-background/70 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                            {command.shortcut}
                          </kbd>
                        )}
                      </button>
                    )
                  })}
                </div>
              )
            })
          )}
        </div>
        <div className="flex items-center justify-between gap-2 border-t bg-muted/40 px-3.5 py-2 text-[11px] text-muted-foreground">
          <span>Type to filter · G then a letter jumps directly</span>
          <span className="hidden items-center gap-1.5 sm:inline-flex">
            <kbd className="rounded border border-border bg-background px-1 py-0.5 font-mono text-[10px]">↑↓</kbd>
            move
            <kbd className="rounded border border-border bg-background px-1 py-0.5 font-mono text-[10px]">Enter</kbd>
            open
          </span>
        </div>
      </DialogContent>
    </Dialog>
  )
}
