import { useEffect, useMemo, useState } from "react"
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  CheckCircle2Icon,
  FileIcon,
  FilePlus2Icon,
  FolderIcon,
  FolderOpenIcon,
  InfoIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  WifiOffIcon,
  XIcon,
} from "lucide-react"
import { CopyButton } from "@/components/copy-button"
import { PageHeader } from "@/components/page-header"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import { api, toCmdError, type AppStatus, type Picked, type RegisterResult } from "@/lib/api"
import { pickFiles, pickFolder } from "@/lib/files"
import { utf8Length } from "@/lib/format"

const MAX_MESSAGE_BYTES = 4096

export function RegisterScreen({
  status,
  onOpenVersion,
  onGoProjects,
}: {
  status: AppStatus
  onOpenVersion: (head: string) => void
  onGoProjects: () => void
}) {
  const [project, setProject] = useState("")
  const [message, setMessage] = useState("")
  const [files, setFiles] = useState<Picked[]>([])
  const [folders, setFolders] = useState<Picked[]>([])
  const [existing, setExisting] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [picking, setPicking] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<RegisterResult | null>(null)

  useEffect(() => {
    let alive = true
    api
      .listProjects()
      .then((list) => {
        if (alive) setExisting(list.map((p) => p.name))
      })
      .catch(() => {})
    return () => {
      alive = false
    }
  }, [])

  const messageBytes = useMemo(() => utf8Length(message), [message])
  const messageTooLong = messageBytes > MAX_MESSAGE_BYTES
  const suspended = status.network_state === "suspended"
  const selectionCount = files.length + folders.length
  const canSubmit =
    !busy && !suspended && project.trim().length > 0 && selectionCount > 0 && !messageTooLong

  async function addFiles() {
    setPicking(true)
    setError(null)
    try {
      const picked = await pickFiles(status.platform)
      setFiles((prev) => {
        const seen = new Set(prev.map((p) => p.location))
        return [...prev, ...picked.filter((p) => !seen.has(p.location))]
      })
    } catch (e) {
      setError(toCmdError(e).message)
    } finally {
      setPicking(false)
    }
  }

  async function addFolder() {
    setPicking(true)
    setError(null)
    try {
      const picked = await pickFolder(status.platform)
      if (picked) {
        setFolders((prev) => (prev.some((p) => p.location === picked.location) ? prev : [...prev, picked]))
      }
    } catch (e) {
      setError(toCmdError(e).message)
    } finally {
      setPicking(false)
    }
  }

  async function submit() {
    if (!canSubmit) return
    setBusy(true)
    setError(null)
    try {
      const res = await api.register(
        project.trim(),
        message,
        files.map((f) => f.location),
        folders.map((f) => f.location)
      )
      setResult(res)
      setFiles([])
      setFolders([])
      setMessage("")
    } catch (e) {
      setError(toCmdError(e).message)
    } finally {
      setBusy(false)
    }
  }

  function resetForAnother() {
    setResult(null)
    setError(null)
  }

  if (result) {
    return (
      <div>
        <PageHeader title="Register" description="A new version of your project." />
        <Card>
          <CardHeader className="justify-items-center text-center">
            <div className="mb-1 grid size-12 place-items-center rounded-xl bg-primary/10 text-primary">
              <CheckCircle2Icon className="size-6" />
            </div>
            <CardTitle className="text-xl">Version registered</CardTitle>
            <CardDescription>
              <bdi>{result.project}</bdi> · {result.file_count} file{result.file_count === 1 ? "" : "s"}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="rounded-lg border bg-muted/40 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-muted-foreground">Version ID</span>
                <CopyButton value={result.head} label="Copy version ID" />
              </div>
              <p className="mt-1 font-mono text-xs break-all select-all">{result.head}</p>
            </div>

            {result.submitted > 0 ? (
              <Alert className="border-primary/30 bg-primary/5">
                <ShieldCheckIcon className="text-primary" />
                <AlertTitle>
                  Submitted to {result.submitted} timestamp calendar{result.submitted === 1 ? "" : "s"}
                </AlertTitle>
                <AlertDescription>
                  Bitcoin confirmation usually takes a few hours. ProofCore keeps checking in the
                  background while unlocked, and you can use “Check now” on the Projects screen at
                  any time.
                  {result.anchor_errors.length > 0 && (
                    <span className="mt-1 block">
                      {result.anchor_errors.length} calendar
                      {result.anchor_errors.length === 1 ? " did" : "s did"} not answer; the others
                      are enough.
                    </span>
                  )}
                </AlertDescription>
              </Alert>
            ) : (
              <Alert className="border-amber-500/40 bg-amber-500/5">
                <AlertTriangleIcon className="text-amber-600 dark:text-amber-400" />
                <AlertTitle>Registered locally — submission is waiting</AlertTitle>
                <AlertDescription>
                  <p>
                    The version is safely stored and signed on this device, but no timestamp
                    calendar accepted the submission yet. ProofCore retries automatically.
                  </p>
                  {result.anchor_errors.length > 0 && (
                    <ul className="mt-2 list-disc space-y-1 pl-4 text-xs">
                      {result.anchor_errors.slice(0, 4).map((err, i) => (
                        <li key={i} className="break-words">
                          <bdi>{err}</bdi>
                        </li>
                      ))}
                    </ul>
                  )}
                </AlertDescription>
              </Alert>
            )}

            <div className="flex flex-col gap-2 sm:flex-row sm:justify-end">
              <Button type="button" variant="ghost" onClick={onGoProjects}>
                Back to projects
              </Button>
              <Button type="button" variant="outline" onClick={resetForAnother}>
                <FilePlus2Icon />
                Register another version
              </Button>
              <Button type="button" onClick={() => onOpenVersion(result.head)}>
                Open version
                <ArrowRightIcon />
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>
    )
  }

  return (
    <div>
      <PageHeader
        title="Register"
        description="Pick files or a folder, describe the version, and ProofCore hashes, encrypts and timestamps it locally."
      />

      <div className="mb-3 grid gap-2 sm:grid-cols-3">
        {[
          { step: "1", title: "Hashed locally", text: "Every file is fingerprinted on this device." },
          { step: "2", title: "Encrypted in your vault", text: "The files themselves never leave the device." },
          { step: "3", title: "Timestamped in public", text: "Only a blinded hash goes to the calendars." },
        ].map((item) => (
          <div key={item.step} className="rounded-xl bg-muted/40 p-2.5 ring-1 ring-border/60">
            <div className="flex items-center gap-1.5 text-[12px] font-semibold">
              <span className="grid size-4 place-items-center rounded-full bg-primary text-[9px] text-primary-foreground">
                {item.step}
              </span>
              {item.title}
            </div>
            <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">{item.text}</p>
          </div>
        ))}
      </div>

      {suspended && (
        <Alert variant="destructive" className="mb-3">
          <AlertTriangleIcon />
          <AlertTitle>Registration is suspended</AlertTitle>
          <AlertDescription>
            The timestamp network appears halted, so new registrations are disabled. Earlier
            projects are safe and can still be viewed, exported, verified and backed up.
          </AlertDescription>
        </Alert>
      )}
      {status.network_state === "offline" && (
        <Alert className="mb-3 border-amber-500/40 bg-amber-500/5">
          <WifiOffIcon />
          <AlertTitle>Offline — you can still register</AlertTitle>
          <AlertDescription>
            The version will be stored on this device and submitted to the timestamp calendars
            automatically once the connection returns.
          </AlertDescription>
        </Alert>
      )}

      <form
        className="grid items-start gap-3 lg:grid-cols-2"
        onSubmit={(event) => {
          event.preventDefault()
          void submit()
        }}
      >
        <Card>
          <CardHeader>
            <CardTitle>What are you registering?</CardTitle>
            <CardDescription>
              Use the same project name for later versions so they stay in one history.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="space-y-1.5">
              <Label htmlFor="project-name">Project name</Label>
              <Input
                id="project-name"
                value={project}
                onChange={(event) => setProject(event.target.value)}
                maxLength={200}
                placeholder="e.g. client-portal"
                disabled={busy || suspended}
                autoComplete="off"
                className="h-10 text-base sm:text-sm"
              />
              {existing.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                  <span className="text-xs text-muted-foreground">Existing:</span>
                  {existing.slice(0, 8).map((name) => (
                    <button
                      key={name}
                      type="button"
                      onClick={() => setProject(name)}
                      disabled={busy || suspended}
                      className="max-w-44 truncate rounded-full border bg-background px-2.5 py-0.5 text-xs text-muted-foreground transition-colors outline-none hover:bg-muted hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/50 disabled:opacity-50"
                    >
                      <bdi>{name}</bdi>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <Label htmlFor="project-message">Message for the verifier (optional)</Label>
                <span
                  className={
                    "text-xs " +
                    (messageTooLong ? "font-medium text-destructive" : "text-muted-foreground")
                  }
                >
                  {messageBytes}/{MAX_MESSAGE_BYTES} bytes
                </span>
              </div>
              <Textarea
                id="project-message"
                value={message}
                onChange={(event) => setMessage(event.target.value)}
                rows={3}
                placeholder="e.g. Final delivery for the Acme contract, milestone 2"
                disabled={busy || suspended}
                aria-invalid={messageTooLong || undefined}
                className="min-h-20 text-base sm:text-sm"
              />
              <p className="text-xs text-muted-foreground">
                The message is stored in the signed record and shown to anyone who verifies the
                bundle. Keep secrets out of it.
              </p>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Files and folders</CardTitle>
            <CardDescription>
              Every file in the selection is recorded by its relative path. Symbolic links are
              refused, not followed.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-col gap-2 sm:flex-row">
              <Button
                type="button"
                variant="outline"
                onClick={addFiles}
                disabled={busy || picking || suspended}
                className="h-10 sm:h-8"
              >
                <FileIcon />
                Choose files…
              </Button>
              <Button
                type="button"
                variant="outline"
                onClick={addFolder}
                disabled={busy || picking || suspended}
                className="h-10 sm:h-8"
              >
                <FolderOpenIcon />
                Choose a folder…
              </Button>
              {selectionCount > 0 && (
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => {
                    setFiles([])
                    setFolders([])
                  }}
                  disabled={busy}
                  className="h-10 sm:ml-auto sm:h-8"
                >
                  Clear selection
                </Button>
              )}
            </div>

            {selectionCount === 0 ? (
              <div className="rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
                Nothing selected yet. Choose one or more files, a whole folder, or both.
              </div>
            ) : (
              <ul className="space-y-1.5">
                {folders.map((folder) => (
                  <li
                    key={folder.location}
                    className="flex items-center gap-2 rounded-lg border bg-muted/30 px-3 py-2"
                  >
                    <FolderIcon className="size-4 shrink-0 text-primary" />
                    <bdi className="min-w-0 flex-1 truncate text-sm font-medium">{folder.name}</bdi>
                    <span className="shrink-0 text-xs text-muted-foreground">whole folder</span>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      onClick={() => setFolders((prev) => prev.filter((f) => f.location !== folder.location))}
                      disabled={busy}
                      aria-label={`Remove folder ${folder.name}`}
                    >
                      <XIcon />
                    </Button>
                  </li>
                ))}
                {files.map((file) => (
                  <li
                    key={file.location}
                    className="flex items-center gap-2 rounded-lg border bg-muted/30 px-3 py-2"
                  >
                    <FileIcon className="size-4 shrink-0 text-muted-foreground" />
                    <bdi className="min-w-0 flex-1 truncate text-sm">{file.name}</bdi>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      onClick={() => setFiles((prev) => prev.filter((f) => f.location !== file.location))}
                      disabled={busy}
                      aria-label={`Remove file ${file.name}`}
                    >
                      <XIcon />
                    </Button>
                  </li>
                ))}
              </ul>
            )}

            <div className="flex items-start gap-2 rounded-lg bg-muted/50 px-3 py-2 text-xs text-muted-foreground">
              <InfoIcon className="mt-0.5 size-3.5 shrink-0" />
              <span>
                Files never leave this device. Only a blinded hash of the signed version is sent to
                public timestamp calendars. After registering, ProofCore submits it automatically.
              </span>
            </div>
          </CardContent>
        </Card>

        {error && (
          <Alert variant="destructive">
            <AlertTriangleIcon />
            <AlertTitle>Could not register</AlertTitle>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}

        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between lg:col-span-2">
          <p className="text-xs text-muted-foreground">
            {selectionCount === 0
              ? "Select at least one file or folder."
              : `${files.length} file${files.length === 1 ? "" : "s"} and ${folders.length} folder${folders.length === 1 ? "" : "s"} selected.`}
          </p>
          <Button type="submit" disabled={!canSubmit} className="h-10 sm:h-9 sm:min-w-48">
            {busy ? (
              <>
                <RefreshCwIcon className="animate-spin" />
                Hashing and submitting…
              </>
            ) : (
              <>
                <FilePlus2Icon />
                Register and timestamp
              </>
            )}
          </Button>
        </div>
      </form>
    </div>
  )
}
