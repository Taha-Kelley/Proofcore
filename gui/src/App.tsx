import { lazy, Suspense, useCallback, useEffect, useState } from "react"
import { listen, type UnlistenFn } from "@tauri-apps/api/event"
import { RefreshCwIcon, TriangleAlertIcon } from "lucide-react"
import { toast } from "sonner"
import { AppShell, type NavScreen } from "@/components/app-shell"
import { Brand } from "@/components/brand"
import { Button } from "@/components/ui/button"
import { api, type AppStatus, type SyncEvent } from "@/lib/api"
import { OnboardingScreen } from "@/screens/onboarding-screen"
import { ProjectsScreen } from "@/screens/projects-screen"
import { RestoreScreen } from "@/screens/restore-screen"
import { UnlockScreen } from "@/screens/unlock-screen"
import { WelcomeScreen } from "@/screens/welcome-screen"

const GuideScreen = lazy(() =>
  import("@/components/guide-screen").then((module) => ({ default: module.GuideScreen }))
)
const RegisterScreen = lazy(() =>
  import("@/screens/register-screen").then((module) => ({ default: module.RegisterScreen }))
)
const SecurityScreen = lazy(() =>
  import("@/screens/security-screen").then((module) => ({ default: module.SecurityScreen }))
)
const VerifyScreen = lazy(() =>
  import("@/screens/verify-screen").then((module) => ({ default: module.VerifyScreen }))
)
const VersionScreen = lazy(() =>
  import("@/screens/version-screen").then((module) => ({ default: module.VersionScreen }))
)

function ScreenLoader() {
  return (
    <div className="flex items-center justify-center gap-2 py-16 text-sm text-muted-foreground">
      <RefreshCwIcon className="size-4 animate-spin" />
      Loading…
    </div>
  )
}

type LockedMode = "auto" | "create" | "restore" | "restore-replace"
type AppScreen = NavScreen | "version"

export function App() {
  const [status, setStatus] = useState<AppStatus | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [lockedMode, setLockedMode] = useState<LockedMode>("auto")
  const [publicVerify, setPublicVerify] = useState(false)
  const [publicGuide, setPublicGuide] = useState(false)
  const [screen, setScreen] = useState<AppScreen>("projects")
  const [versionHead, setVersionHead] = useState<string | null>(null)
  const [refreshTick, setRefreshTick] = useState(0)

  const refreshStatus = useCallback(async () => {
    const next = await api.getStatus()
    setStatus(next)
    return next
  }, [])

  useEffect(() => {
    let alive = true
    void (async () => {
      try {
        const next = await api.getStatus()
        if (alive) setStatus(next)
      } catch (e) {
        if (alive) {
          setLoadError(e && typeof e === "object" && "message" in e ? String(e.message) : "Could not reach the backend.")
        }
      }
    })()
    return () => {
      alive = false
    }
  }, [])

  useEffect(() => {
    let disposed = false
    const unlisteners: UnlistenFn[] = []

    async function setup() {
      try {
        const onLocked = await listen("vault-locked", () => {
          if (disposed) return
          void (async () => {
            try {
              const next = await api.getStatus()
              setStatus(next)
            } catch {
              // keep the current status; the lock screen will refresh on next action
            }
            setLockedMode("auto")
            setPublicVerify(false)
            setPublicGuide(false)
            setScreen("projects")
            setVersionHead(null)
            toast.info("Vault locked after inactivity.")
          })()
        })
        const onSync = await listen<SyncEvent>("sync-finished", (event) => {
          if (disposed) return
          void (async () => {
            try {
              const next = await api.getStatus()
              setStatus(next)
            } catch {
              // ignore
            }
            setRefreshTick((t) => t + 1)
            const payload = event.payload
            if (payload?.ok && payload.result) {
              const r = payload.result
              if (r.submitted > 0 || r.upgraded > 0) {
                const parts: string[] = []
                if (r.upgraded > 0) parts.push(`${r.upgraded} proof${r.upgraded === 1 ? "" : "s"} upgraded`)
                if (r.submitted > 0) parts.push(`${r.submitted} submitted to calendars`)
                toast.success(`Background check: ${parts.join(", ")}.`)
              }
            }
          })()
        })
        if (disposed) {
          onLocked()
          onSync()
          return
        }
        unlisteners.push(onLocked, onSync)
      } catch {
        // Event bridge unavailable (plain browser preview); polling still works.
      }
    }
    void setup()
    return () => {
      disposed = true
      unlisteners.forEach((u) => u())
    }
  }, [])

  useEffect(() => {
    window.scrollTo({ top: 0 })
  }, [screen, versionHead, lockedMode, publicVerify, publicGuide])

  const unlocked = status?.unlocked === true

  useEffect(() => {
    if (!unlocked) return
    let lastTouch = 0
    function touch() {
      const at = Date.now()
      if (at - lastTouch < 15_000) return
      lastTouch = at
      void api.touchActivity().catch(() => {})
    }
    function onVisible() {
      if (document.visibilityState === "visible") touch()
    }
    window.addEventListener("pointerdown", touch, { passive: true })
    window.addEventListener("keydown", touch)
    window.addEventListener("touchstart", touch, { passive: true })
    document.addEventListener("visibilitychange", onVisible)
    return () => {
      window.removeEventListener("pointerdown", touch)
      window.removeEventListener("keydown", touch)
      window.removeEventListener("touchstart", touch)
      document.removeEventListener("visibilitychange", onVisible)
    }
  }, [unlocked])

  const handleAuthed = useCallback(async () => {
    try {
      await refreshStatus()
    } catch {
      // fall through
    }
    setLockedMode("auto")
    setPublicVerify(false)
    setPublicGuide(false)
    setScreen("projects")
    setVersionHead(null)
    setRefreshTick((t) => t + 1)
  }, [refreshStatus])

  const handleLock = useCallback(async () => {
    try {
      await api.lock()
      await refreshStatus()
    } catch (e) {
      toast.error(e && typeof e === "object" && "message" in e ? String(e.message) : "Could not lock the vault.")
    }
    setLockedMode("auto")
    setPublicVerify(false)
    setPublicGuide(false)
    setScreen("projects")
    setVersionHead(null)
  }, [refreshStatus])

  const handleNavigate = useCallback((next: NavScreen) => {
    setScreen(next)
    setVersionHead(null)
  }, [])

  if (loadError) {
    return (
      <div className="grid min-h-dvh place-items-center bg-background p-6">
        <div className="w-full max-w-sm space-y-3 rounded-xl border bg-card p-5 text-center">
          <TriangleAlertIcon className="mx-auto size-8 text-destructive" />
          <h1 className="font-medium">ProofCore could not start</h1>
          <p className="text-sm text-muted-foreground">{loadError}</p>
          <Button type="button" onClick={() => window.location.reload()}>
            <RefreshCwIcon />
            Try again
          </Button>
        </div>
      </div>
    )
  }

  if (!status) {
    return (
      <div className="flex min-h-dvh flex-col items-center justify-center gap-3 bg-background">
        <Brand />
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <RefreshCwIcon className="size-4 animate-spin" />
          Opening ProofCore…
        </div>
      </div>
    )
  }

  // Creation and restore unlock the vault in the backend before the user has finished
  // these flows (words, confirmation, fingerprint), so they must stay on screen even
  // when a background status refresh reports the vault as unlocked.
  if (lockedMode === "create") {
    return <OnboardingScreen onDone={handleAuthed} onBack={() => setLockedMode("auto")} />
  }
  if (lockedMode === "restore" || lockedMode === "restore-replace") {
    return (
      <RestoreScreen
        platform={status.platform}
        replaceExisting={lockedMode === "restore-replace"}
        onBack={() => setLockedMode("auto")}
        onDone={handleAuthed}
      />
    )
  }

  if (!unlocked) {
    if (publicGuide) {
      return (
        <Suspense fallback={<ScreenLoader />}>
          <GuideScreen standalone onBack={() => setPublicGuide(false)} />
        </Suspense>
      )
    }
    if (publicVerify) {
      return (
        <Suspense fallback={<ScreenLoader />}>
          <VerifyScreen status={status} onBack={() => setPublicVerify(false)} />
        </Suspense>
      )
    }
    if (!status.has_vault) {
      return (
        <WelcomeScreen
          onCreate={() => setLockedMode("create")}
          onRestore={() => setLockedMode("restore")}
          onGuide={() => setPublicGuide(true)}
        />
      )
    }
    return (
      <UnlockScreen
        onUnlocked={handleAuthed}
        onVerify={() => setPublicVerify(true)}
        onRestore={() => setLockedMode("restore-replace")}
        onGuide={() => setPublicGuide(true)}
      />
    )
  }

  const navScreen: NavScreen = screen === "version" ? "projects" : screen

  return (
    <>
      <AppShell status={status} screen={navScreen} onNavigate={handleNavigate} onLock={() => void handleLock()}>
        <Suspense fallback={<ScreenLoader />}>
        {screen === "projects" && (
          <ProjectsScreen
            status={status}
            refreshTick={refreshTick}
            onRegister={() => handleNavigate("register")}
            onOpenVersion={(head) => {
              setVersionHead(head)
              setScreen("version")
            }}
            onStatusRefresh={async () => {
              await refreshStatus()
            }}
            onGuide={() => handleNavigate("guide")}
          />
        )}
        {screen === "register" && (
          <RegisterScreen
            status={status}
            onOpenVersion={(head) => {
              setVersionHead(head)
              setScreen("version")
            }}
            onGoProjects={() => handleNavigate("projects")}
          />
        )}
        {screen === "version" && versionHead && (
          <VersionScreen
            status={status}
            head={versionHead}
            refreshTick={refreshTick}
            onBack={() => handleNavigate("projects")}
            onStatusRefresh={async () => {
              await refreshStatus()
            }}
          />
        )}
        {screen === "verify" && <VerifyScreen status={status} />}
        {screen === "guide" && <GuideScreen onNavigate={handleNavigate} />}
        {screen === "security" && (
          <SecurityScreen
            status={status}
            onStatusRefresh={async () => {
              await refreshStatus()
            }}
          />
        )}
        </Suspense>
      </AppShell>
    </>
  )
}

export default App
