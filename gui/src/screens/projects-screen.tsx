import { useCallback, useEffect, useState } from "react"
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  BookOpenTextIcon,
  FilePlus2Icon,
  FolderLockIcon,
  RefreshCwIcon,
  WifiOffIcon,
} from "lucide-react"
import { CopyButton } from "@/components/copy-button"
import { DateBoth } from "@/components/date-both"
import { PageHeader } from "@/components/page-header"
import { EvidenceBadge } from "@/components/status-badges"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { api, toCmdError, type AppStatus, type ProjectInfo, type SyncResult } from "@/lib/api"
import { shortId } from "@/lib/format"
import { toast } from "sonner"

export function ProjectsScreen({
  status,
  refreshTick,
  onRegister,
  onOpenVersion,
  onStatusRefresh,
  onGuide,
}: {
  status: AppStatus
  refreshTick: number
  onRegister: () => void
  onOpenVersion: (head: string) => void
  onStatusRefresh: () => Promise<void>
  onGuide?: () => void
}) {
  const [projects, setProjects] = useState<ProjectInfo[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [checking, setChecking] = useState(false)

  const load = useCallback(async () => {
    try {
      const list = await api.listProjects()
      setProjects(list)
      setError(null)
    } catch (e) {
      setError(toCmdError(e).message)
    }
  }, [])

  useEffect(() => {
    let alive = true
    void (async () => {
      try {
        const list = await api.listProjects()
        if (alive) {
          setProjects(list)
          setError(null)
        }
      } catch (e) {
        if (alive) setError(toCmdError(e).message)
      }
    })()
    return () => {
      alive = false
    }
  }, [refreshTick])

  async function checkNow() {
    setChecking(true)
    try {
      const result: SyncResult = await api.syncNow()
      await onStatusRefresh()
      await load()
      const parts: string[] = []
      if (result.upgraded > 0) parts.push(`${result.upgraded} proof${result.upgraded === 1 ? "" : "s"} upgraded`)
      if (result.submitted > 0) parts.push(`${result.submitted} submitted to calendars`)
      if (parts.length === 0) parts.push("no new timestamp data yet")
      if (result.anchor_errors.length > 0) {
        toast.warning(`Check finished: ${parts.join(", ")}. Some calendars did not answer.`)
      } else {
        toast.success(`Check finished: ${parts.join(", ")}.`)
      }
    } catch (e) {
      toast.error(toCmdError(e).message)
    } finally {
      setChecking(false)
    }
  }

  const network = status.network_state
  const suspended = network === "suspended"
  const running = checking || status.sync.running
  const explorerCount = status.settings.explorers.length

  return (
    <div>
      <PageHeader
        title="Projects"
        description="Versions registered on this device. Open a version to export, timestamp, or check its evidence."
        actions={
          <>
            <Button type="button" variant="outline" onClick={checkNow} disabled={running}>
              <RefreshCwIcon className={running ? "animate-spin" : undefined} />
              {running ? "Checking…" : "Check now"}
            </Button>
            <Button type="button" onClick={onRegister} disabled={suspended}>
              <FilePlus2Icon />
              Register files
            </Button>
          </>
        }
      />

      <div className="mb-3 flex justify-center">
        <div className="inline-flex max-w-full items-center gap-2 rounded-full border border-border/70 bg-card/80 py-0.5 pr-1 pl-3 text-[11px] shadow-xs backdrop-blur">
          <span className="shrink-0 whitespace-nowrap text-muted-foreground">Fingerprint</span>
          <span className="font-mono font-medium whitespace-nowrap text-foreground">
            {shortId(status.fingerprint ?? "", 14, 8)}
          </span>
          <CopyButton value={status.fingerprint ?? ""} label="Copy fingerprint" />
        </div>
      </div>

      {suspended && (
        <Alert variant="destructive" className="mb-3">
          <AlertTriangleIcon />
          <AlertTitle>Registration is suspended</AlertTitle>
          <AlertDescription>
            At least three sources answered and none has seen a new Bitcoin block for more than 24
            hours, so new registrations are disabled. Your earlier projects are safe: viewing,
            export, verification, backup and restore still work. ProofCore will lift this
            automatically once the network is producing blocks again.
          </AlertDescription>
        </Alert>
      )}
      {network === "offline" && (
        <Alert className="mb-3 border-amber-500/40 bg-amber-500/5">
          <WifiOffIcon />
          <AlertTitle>Offline — submissions will wait</AlertTitle>
          <AlertDescription>
            The block explorers could not be reached. Registration still works on this device; new
            versions are submitted to the timestamp calendars automatically as soon as the
            connection returns.
          </AlertDescription>
        </Alert>
      )}
      {network === "migrated" && (
        <Alert className="mb-3">
          <AlertTriangleIcon />
          <AlertTitle>A replacement anchor network is available</AlertTitle>
          <AlertDescription>
            This version of ProofCore has been marked as migrated. Existing projects remain
            readable and verifiable.
          </AlertDescription>
        </Alert>
      )}

      <Card size="sm" className="mb-3 bg-card/80">
        <CardContent className="flex flex-col gap-1 text-[13px]">
          <div className="flex items-start gap-2">
            {status.sync.running ? (
              <RefreshCwIcon className="mt-0.5 size-4 shrink-0 animate-spin text-primary" />
            ) : (
              <RefreshCwIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
            )}
            <div className="min-w-0 space-y-0.5">
              {status.sync.running ? (
                <p className="font-medium">Checking timestamp calendars and the Bitcoin network…</p>
              ) : status.sync.last_checked_at ? (
                <p>
                  Last checked <DateBoth unix={status.sync.last_checked_at} />
                  {status.sync.sources_answered !== null && (
                    <span className="text-muted-foreground">
                      {" "}
                      · {status.sync.sources_answered} of {explorerCount} explorers answered
                    </span>
                  )}
                </p>
              ) : (
                <p>Not checked yet. ProofCore checks automatically every hour while unlocked.</p>
              )}
              <p className="text-xs text-muted-foreground">
                Reaching a Bitcoin block usually takes a few hours. ProofCore keeps checking in the
                background — you can close this screen and come back later.
              </p>
              {status.sync.last_error && (
                <p className="text-xs text-amber-700 dark:text-amber-300">
                  Last check had a problem: {status.sync.last_error}
                </p>
              )}
            </div>
          </div>
        </CardContent>
      </Card>

      {error && (
        <Alert variant="destructive" className="mb-3">
          <AlertTriangleIcon />
          <AlertTitle>Could not load projects</AlertTitle>
          <AlertDescription className="flex flex-col gap-2">
            <span>{error}</span>
            <div>
              <Button type="button" variant="outline" size="sm" onClick={() => void load()}>
                Try again
              </Button>
            </div>
          </AlertDescription>
        </Alert>
      )}

      {projects === null && !error && (
        <div className="space-y-3">
          {[0, 1].map((i) => (
            <Card key={i}>
              <CardHeader>
                <Skeleton className="h-5 w-40" />
                <Skeleton className="h-4 w-64" />
              </CardHeader>
              <CardContent className="space-y-2">
                <Skeleton className="h-16 w-full" />
                <Skeleton className="h-16 w-full" />
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {projects !== null && projects.length === 0 && (
        <Card className="border-dashed bg-card/80">
          <CardContent className="flex flex-col items-center gap-3 py-7 text-center">
            <div className="grid size-12 place-items-center rounded-2xl bg-primary/10 text-primary">
              <FolderLockIcon className="size-6" />
            </div>
            <div className="space-y-1">
              <h2 className="font-medium">No projects yet</h2>
              <p className="mx-auto max-w-sm text-sm leading-relaxed text-muted-foreground">
                Register a folder or a few files to prove they existed today. You can register a new
                version of the same project later.
              </p>
            </div>
            <Button type="button" onClick={onRegister} disabled={suspended} className="h-9 px-4">
              <FilePlus2Icon />
              Register your first project
            </Button>
            <div className="mt-0.5 grid w-full max-w-xl gap-2 text-left sm:grid-cols-3">
              {[
                "Share your fingerprint with the verifier first.",
                "Register files or a folder — hashing stays on this device.",
                "Wait for Bitcoin, then export a bundle to verify.",
              ].map((tip, index) => (
                <div key={tip} className="rounded-xl bg-muted/40 p-2.5 text-[11px] leading-relaxed text-muted-foreground ring-1 ring-border/60">
                  <span className="font-semibold text-primary">{index + 1}.</span> {tip}
                </div>
              ))}
            </div>
            {onGuide && (
              <Button type="button" variant="link" size="sm" onClick={onGuide} className="text-muted-foreground hover:text-foreground">
                <BookOpenTextIcon />
                How ProofCore works
              </Button>
            )}
          </CardContent>
        </Card>
      )}

      {projects !== null && projects.length > 0 && (
        <div className="grid items-start gap-3 xl:grid-cols-2">
          {projects.map((project) => {
            const versions = [...project.versions].sort(
              (a, b) => b.device_time - a.device_time || b.head.localeCompare(a.head)
            )
            return (
              <Card
                key={project.id}
                className="transition-all duration-200 hover:-translate-y-0.5 hover:shadow-md hover:ring-primary/20"
              >
                <CardHeader>
                  <div className="flex flex-wrap items-center gap-2">
                    <CardTitle className="min-w-0 text-base break-words">
                      <bdi>{project.name}</bdi>
                    </CardTitle>
                    <Badge variant="secondary">
                      {versions.length} version{versions.length === 1 ? "" : "s"}
                    </Badge>
                  </div>
                  <CardDescription>
                    Newest first. Open a version to export a bundle, add a timestamp, or attach a
                    witness.
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-1.5">
                  {versions.map((version) => (
                    <button
                      key={version.head}
                      type="button"
                      onClick={() => onOpenVersion(version.head)}
                      className="group flex w-full flex-col gap-1.5 rounded-xl border bg-background p-3 text-left transition-all outline-none hover:border-primary/25 hover:bg-muted/30 focus-visible:ring-3 focus-visible:ring-ring/50"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <EvidenceBadge evidence={version.evidence} />
                        <span className="text-xs text-muted-foreground">
                          <DateBoth unix={version.device_time} />
                        </span>
                      </div>
                      <p className="text-sm font-medium break-words whitespace-pre-wrap">
                        {version.message.trim() ? (
                          <bdi>{version.message}</bdi>
                        ) : (
                          <span className="font-normal text-muted-foreground italic">No message</span>
                        )}
                      </p>
                      <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                        <span className="min-w-0 truncate">
                          {version.file_count} file{version.file_count === 1 ? "" : "s"} ·{" "}
                          <span className="font-mono">{version.head.slice(0, 12)}…</span>
                        </span>
                        <span className="inline-flex shrink-0 items-center gap-1 font-medium text-primary">
                          Open
                          <ArrowRightIcon className="size-3.5 transition-transform group-hover:translate-x-0.5" />
                        </span>
                      </div>
                    </button>
                  ))}
                </CardContent>
              </Card>
            )
          })}
        </div>
      )}
    </div>
  )
}

