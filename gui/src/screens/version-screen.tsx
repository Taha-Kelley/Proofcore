import { useCallback, useEffect, useMemo, useState } from "react"
import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  BitcoinIcon,
  CheckCircle2Icon,
  ClockIcon,
  DownloadIcon,
  FileTextIcon,
  InfoIcon,
  PenLineIcon,
  RefreshCwIcon,
  SendIcon,
  ShieldAlertIcon,
  StampIcon,
  TimerIcon,
  UserRoundCheckIcon,
} from "lucide-react"
import { CopyButton } from "@/components/copy-button"
import { DateBoth } from "@/components/date-both"
import { EvidenceBadge } from "@/components/status-badges"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Skeleton } from "@/components/ui/skeleton"
import {
  api,
  toCmdError,
  type AppStatus,
  type ExportResult,
  type ProofInfo,
  type VersionDetail,
} from "@/lib/api"
import { pickOpenFile, pickSave } from "@/lib/files"
import { formatBytes, shortId } from "@/lib/format"
import { toast } from "sonner"

function slug(text: string): string {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "project"
}

function ProofRow({ proof }: { proof: ProofInfo }) {
  if (proof.anchor === "ots" && proof.status === "bitcoin") {
    return (
      <li className="flex items-start gap-2.5 rounded-lg border bg-muted/30 px-3 py-2.5">
        <BitcoinIcon className="mt-0.5 size-4 shrink-0 text-primary" />
        <div className="min-w-0 text-sm">
          <div className="font-medium">OpenTimestamps — Bitcoin block #{proof.block_height}</div>
          <div className="text-xs text-muted-foreground">
            Block time is accurate to about ±2 hours. Verification needs 6 confirmations and the
            block headers from a source the verifier trusts.
          </div>
        </div>
      </li>
    )
  }
  if (proof.anchor === "ots" && proof.status === "pending") {
    return (
      <li className="flex items-start gap-2.5 rounded-lg border bg-muted/30 px-3 py-2.5">
        <ClockIcon className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400" />
        <div className="min-w-0 text-sm">
          <div className="font-medium">OpenTimestamps — waiting for Bitcoin</div>
          <div className="text-xs text-muted-foreground">
            Submitted to the calendars. Reaching a Bitcoin block usually takes a few hours.
          </div>
        </div>
      </li>
    )
  }
  if (proof.anchor === "rfc3161") {
    return (
      <li className="flex items-start gap-2.5 rounded-lg border bg-muted/30 px-3 py-2.5">
        <StampIcon className="mt-0.5 size-4 shrink-0 text-primary" />
        <div className="min-w-0 text-sm">
          <div className="font-medium">RFC 3161 timestamp</div>
          <div className="text-xs text-muted-foreground">
            Signed by a timestamp authority. A verifier must supply that authority's root
            certificate for this proof to count.
          </div>
        </div>
      </li>
    )
  }
  return (
    <li className="flex items-start gap-2.5 rounded-lg border bg-muted/30 px-3 py-2.5">
      <InfoIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
      <div className="min-w-0 text-sm">
        <div className="font-medium">
          <bdi>{proof.anchor}</bdi> proof
        </div>
        <div className="text-xs text-muted-foreground">
          This anchor type is not recognized by this version; a newer verifier may read it.
        </div>
      </div>
    </li>
  )
}

export function VersionScreen({
  status,
  head,
  refreshTick,
  onBack,
  onStatusRefresh,
}: {
  status: AppStatus
  head: string
  refreshTick: number
  onBack: () => void
  onStatusRefresh: () => Promise<void>
}) {
  const [detail, setDetail] = useState<VersionDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [exportMode, setExportMode] = useState<"all" | "selected">("all")
  const [tsaUrl, setTsaUrl] = useState(status.settings.tsa_url)
  const [busy, setBusy] = useState<string | null>(null)
  const [exportResult, setExportResult] = useState<ExportResult | null>(null)

  const load = useCallback(async () => {
    try {
      const next = await api.versionDetail(head)
      setDetail(next)
      setLoadError(null)
      setSelected((prev) => {
        const valid = new Set(next.files.map((f) => f.path))
        return new Set([...prev].filter((p) => valid.has(p)))
      })
    } catch (e) {
      setLoadError(toCmdError(e).message)
    } finally {
      setLoading(false)
    }
  }, [head])

  useEffect(() => {
    let alive = true
    void (async () => {
      try {
        const next = await api.versionDetail(head)
        if (alive) {
          setDetail(next)
          setLoadError(null)
          setSelected((prev) => {
            const valid = new Set(next.files.map((f) => f.path))
            return new Set([...prev].filter((p) => valid.has(p)))
          })
        }
      } catch (e) {
        if (alive) setLoadError(toCmdError(e).message)
      } finally {
        if (alive) setLoading(false)
      }
    })()
    return () => {
      alive = false
    }
  }, [head, refreshTick])

  const files = detail?.files ?? []
  const selectedCount = selected.size
  const allSelected = files.length > 0 && selectedCount === files.length
  const projectName = detail?.project ?? ""

  const exportName = useMemo(
    () => `proof-${slug(projectName)}-${head.slice(0, 8)}.zip`,
    [projectName, head]
  )

  function toggle(path: string, checked: boolean) {
    setSelected((prev) => {
      const next = new Set(prev)
      if (checked) next.add(path)
      else next.delete(path)
      return next
    })
  }

  function toggleAll(checked: boolean) {
    setSelected(checked ? new Set(files.map((f) => f.path)) : new Set())
  }

  async function doExport() {
    if (!detail) return
    const only = exportMode === "selected" ? Array.from(selected) : null
    if (exportMode === "selected" && (!only || only.length === 0)) {
      toast.error("Select at least one file, or choose to export all files.")
      return
    }
    try {
      const location = await pickSave(status.platform, {
        title: "Export proof bundle",
        suggestedName: exportName,
        filters: [{ name: "Proof bundle", extensions: ["zip"] }],
        mime: "application/zip",
      })
      if (!location) return
      setBusy("export")
      try {
        const res = await api.exportBundle(head, only, location)
        setExportResult(res)
        toast.success("Bundle exported.")
      } catch (e) {
        toast.error(toCmdError(e).message)
      } finally {
        setBusy(null)
      }
    } catch (e) {
      toast.error(toCmdError(e).message)
    }
  }

  async function doAddTimestamp() {
    const url = tsaUrl.trim()
    if (!url) {
      toast.error("Enter the address of an RFC 3161 timestamp authority.")
      return
    }
    setBusy("tsa")
    try {
      await api.addTimestamp(head, url)
      toast.success("RFC 3161 timestamp added.")
      await load()
      await onStatusRefresh()
    } catch (e) {
      toast.error(toCmdError(e).message)
    } finally {
      setBusy(null)
    }
  }

  async function doAttachWitness() {
    try {
      const picked = await pickOpenFile(status.platform, {
        title: "Choose a witness file",
        filters: [{ name: "Witness file", extensions: ["proof", "witness", "cbor", "bin"] }, { name: "All files", extensions: ["*"] }],
      })
      if (!picked) return
      setBusy("attach-witness")
      try {
        const res = await api.addWitness(picked.location)
        toast.success(`Witness attached from ${shortId(res.identity)}.`)
        await load()
      } catch (e) {
        toast.error(toCmdError(e).message)
      } finally {
        setBusy(null)
      }
    } catch (e) {
      toast.error(toCmdError(e).message)
    }
  }

  async function doCreateWitness() {
    try {
      const location = await pickSave(status.platform, {
        title: "Save witness file",
        suggestedName: `witness-${head.slice(0, 8)}.proof`,
        filters: [{ name: "Witness file", extensions: ["proof"] }],
        mime: "application/octet-stream",
      })
      if (!location) return
      setBusy("create-witness")
      try {
        await api.createWitness(head, location)
        toast.success("Witness file saved.")
      } catch (e) {
        toast.error(toCmdError(e).message)
      } finally {
        setBusy(null)
      }
    } catch (e) {
      toast.error(toCmdError(e).message)
    }
  }

  async function doRenew() {
    setBusy("renew")
    try {
      const res = await api.renew(head)
      if (res.submitted > 0) toast.success("Renewal created and submitted to the calendars.")
      else toast.warning("Renewal created, but no calendar accepted it yet. It will be retried automatically.")
      await load()
    } catch (e) {
      toast.error(toCmdError(e).message)
    } finally {
      setBusy(null)
    }
  }

  async function doResubmit() {
    setBusy("resubmit")
    try {
      const res = await api.resubmit(head)
      if (res.submitted > 0) toast.success(`Submitted again to ${res.submitted} calendar${res.submitted === 1 ? "" : "s"}.`)
      else if (res.anchor_errors.length === 0) toast.info("This version already has the maximum number of timestamp submissions.")
      else toast.warning(`No calendar accepted the submission: ${res.anchor_errors[0]}`)
      await load()
    } catch (e) {
      toast.error(toCmdError(e).message)
    } finally {
      setBusy(null)
    }
  }

  if (loading && !detail) {
    return (
      <div className="space-y-3">
        <Skeleton className="h-8 w-28" />
        <Skeleton className="h-6 w-56" />
        <Card>
          <CardContent className="space-y-3 py-2">
            <Skeleton className="h-5 w-40" />
            <Skeleton className="h-16 w-full" />
            <Skeleton className="h-24 w-full" />
          </CardContent>
        </Card>
      </div>
    )
  }

  if (loadError && !detail) {
    return (
      <div>
        <Button type="button" variant="ghost" size="sm" onClick={onBack}>
          <ArrowLeftIcon />
          Projects
        </Button>
        <Alert variant="destructive" className="mt-4">
          <AlertTriangleIcon />
          <AlertTitle>Could not open this version</AlertTitle>
          <AlertDescription className="flex flex-col gap-2">
            <span>{loadError}</span>
            <div>
              <Button type="button" variant="outline" size="sm" onClick={() => void load()}>
                Try again
              </Button>
            </div>
          </AlertDescription>
        </Alert>
      </div>
    )
  }

  if (!detail) return null
  const version = detail.version

  return (
    <div>
      <Button type="button" variant="ghost" size="sm" onClick={onBack} className="-ml-2">
        <ArrowLeftIcon />
        Projects
      </Button>

      <div className="mt-1 mb-4 flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <div className="text-xs font-medium tracking-wide text-muted-foreground uppercase">Version</div>
          <h1 className="text-2xl font-semibold tracking-tight break-words">
            <bdi>{detail.project}</bdi>
          </h1>
        </div>
        <EvidenceBadge evidence={version.evidence} className="self-start" />
      </div>

      <div className="grid items-start gap-3 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Record</CardTitle>
            <CardDescription>
              Signed on this device. The device clock is informational and never evidence of a
              date — only the timestamp proofs below can prove when the files existed.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="rounded-lg border bg-muted/30 p-3">
              <div className="text-xs font-medium text-muted-foreground">Message</div>
              <p className="mt-1 text-sm break-words whitespace-pre-wrap">
                {version.message.trim() ? (
                  <bdi>{version.message}</bdi>
                ) : (
                  <span className="text-muted-foreground italic">No message</span>
                )}
              </p>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="rounded-lg border p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-muted-foreground">Version ID</span>
                  <CopyButton value={version.head} label="Copy version ID" />
                </div>
                <p className="mt-1 font-mono text-xs break-all select-all">{version.head}</p>
              </div>
              <div className="space-y-2 rounded-lg border p-3 text-sm">
                <div className="flex justify-between gap-3">
                  <span className="text-muted-foreground">Registered</span>
                  <span className="text-right text-xs">
                    <DateBoth unix={version.device_time} />
                  </span>
                </div>
                <div className="flex justify-between gap-3">
                  <span className="text-muted-foreground">Files</span>
                  <span>{version.file_count}</span>
                </div>
                {version.parents.length > 0 && (
                  <div className="flex justify-between gap-3">
                    <span className="text-muted-foreground">Parent versions</span>
                    <span>{version.parents.length}</span>
                  </div>
                )}
              </div>
            </div>

            {version.evidence === "local" && (
              <Alert className="border-amber-500/40 bg-amber-500/5">
                <ShieldAlertIcon className="text-amber-600 dark:text-amber-400" />
                <AlertTitle>Local only — no timestamp proof yet</AlertTitle>
                <AlertDescription>
                  Use “Submit again” below to send the version to the OpenTimestamps calendars, or
                  add an RFC 3161 timestamp. An exported bundle will stay unverifiable until a proof
                  is attached.
                </AlertDescription>
              </Alert>
            )}
            {version.evidence === "pending" && (
              <Alert className="border-amber-500/40 bg-amber-500/5">
                <ClockIcon className="text-amber-600 dark:text-amber-400" />
                <AlertTitle>Waiting for Bitcoin</AlertTitle>
                <AlertDescription>
                  The version was submitted to the timestamp calendars. Reaching a Bitcoin block
                  usually takes a few hours; ProofCore keeps checking while unlocked.
                </AlertDescription>
              </Alert>
            )}
            {version.evidence === "anchored" && (
              <Alert className="border-primary/30 bg-primary/5">
                <CheckCircle2Icon className="text-primary" />
                <AlertTitle>Timestamp evidence attached</AlertTitle>
                <AlertDescription>
                  “Proven” means a timestamp proof exists for this version or a later document that
                  covers it. Export the bundle and verify it with your fingerprint to confirm the
                  proven date.
                </AlertDescription>
              </Alert>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Timestamp proofs</CardTitle>
            <CardDescription>
              Proofs attached directly to this version. Later versions, renewals and witnesses can
              also cover it.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {detail.proofs.length === 0 ? (
              <p className="text-sm text-muted-foreground">No proofs attached to this version yet.</p>
            ) : (
              <ul className="space-y-2">
                {detail.proofs.map((proof, index) => (
                  <ProofRow key={index} proof={proof} />
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="space-y-1">
                <CardTitle>Files</CardTitle>
                <CardDescription>
                  {files.length} file{files.length === 1 ? "" : "s"} in this version. Tick files to
                  disclose only those in a partial export.
                </CardDescription>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => toggleAll(!allSelected)}
                disabled={files.length === 0}
              >
                {allSelected ? "Clear selection" : "Select all"}
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            {files.length === 0 ? (
              <p className="text-sm text-muted-foreground">This version lists no files.</p>
            ) : (
              <ul className="max-h-80 divide-y overflow-y-auto rounded-lg border">
                {files.map((file) => (
                  <li key={file.path} className="flex items-start gap-2.5 px-3 py-2">
                    <Checkbox
                      checked={selected.has(file.path)}
                      onCheckedChange={(checked) => toggle(file.path, checked === true)}
                      aria-label={`Select ${file.path}`}
                      className="mt-0.5"
                    />
                    <FileTextIcon className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
                    <bdi className="min-w-0 flex-1 text-sm break-all">{file.path}</bdi>
                    <span className="shrink-0 text-xs text-muted-foreground">{formatBytes(file.size)}</span>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Export a proof bundle</CardTitle>
            <CardDescription>
              A bundle contains the signed records, the timestamp proofs and the disclosed files.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <RadioGroup
              value={exportMode}
              onValueChange={(value) => setExportMode(value === "selected" ? "selected" : "all")}
              className="gap-2"
            >
              <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-sm">
                <RadioGroupItem value="all" className="mt-0.5" />
                <span>
                  <span className="font-medium">All files ({files.length})</span>
                  <span className="block text-xs text-muted-foreground">
                    The verifier sees every file in this version.
                  </span>
                </span>
              </label>
              <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-sm">
                <RadioGroupItem value="selected" className="mt-0.5" />
                <span>
                  <span className="font-medium">
                    Only selected files ({selectedCount} of {files.length})
                  </span>
                  <span className="block text-xs text-muted-foreground">
                    The verifier sees “{selectedCount || "N"} of {files.length} files”. The bundle
                    still lists the messages of earlier and later versions.
                  </span>
                </span>
              </label>
            </RadioGroup>

            <Alert className="border-amber-500/40 bg-amber-500/5">
              <AlertTriangleIcon className="text-amber-600 dark:text-amber-400" />
              <AlertTitle>Exported files are not encrypted</AlertTitle>
              <AlertDescription>
                Anyone who receives the bundle can read every file it contains. Use a partial export
                to disclose only what the verifier needs.
              </AlertDescription>
            </Alert>

            {exportResult && (
              <div className="rounded-lg border border-primary/30 bg-primary/5 p-3 text-sm">
                <div className="flex items-start gap-2">
                  <CheckCircle2Icon className="mt-0.5 size-4 shrink-0 text-primary" />
                  <div className="min-w-0">
                    <p className="font-medium">
                      Saved {exportResult.file_count} file{exportResult.file_count === 1 ? "" : "s"} (
                      {formatBytes(exportResult.bytes)}){exportResult.partial ? " — partial disclosure" : ""}
                    </p>
                    <p className="mt-0.5 text-xs break-all text-muted-foreground">
                      <bdi>{exportResult.location}</bdi>
                    </p>
                    <p className="mt-1 text-xs text-muted-foreground">
                      Give the bundle to your verifier together with the fingerprint you shared in
                      advance.
                    </p>
                  </div>
                </div>
              </div>
            )}

            <Button
              type="button"
              onClick={doExport}
              disabled={busy !== null || (exportMode === "selected" && selectedCount === 0)}
              className="h-10 w-full sm:h-9 sm:w-auto"
            >
              {busy === "export" ? (
                <>
                  <RefreshCwIcon className="animate-spin" />
                  Writing bundle…
                </>
              ) : (
                <>
                  <DownloadIcon />
                  Export bundle…
                </>
              )}
            </Button>
          </CardContent>
        </Card>

        <div className="grid gap-3 lg:grid-cols-2 xl:col-span-2">
          <Card>
            <CardHeader>
              <CardTitle>RFC 3161 timestamp</CardTitle>
              <CardDescription>
                Ask a timestamp authority to sign this version's ID. The verifier must trust that
                authority's root certificate.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="tsa-url">Timestamp authority address</Label>
                <Input
                  id="tsa-url"
                  value={tsaUrl}
                  onChange={(event) => setTsaUrl(event.target.value)}
                  placeholder="https://freetsa.org/tsr"
                  spellCheck={false}
                  autoCapitalize="none"
                  autoCorrect="off"
                  disabled={busy !== null}
                  className="h-10 font-mono text-base sm:text-sm"
                />
              </div>
              <Button
                type="button"
                variant="outline"
                onClick={doAddTimestamp}
                disabled={busy !== null || tsaUrl.trim().length === 0}
                className="h-10 w-full sm:h-8 sm:w-auto"
              >
                {busy === "tsa" ? (
                  <>
                    <RefreshCwIcon className="animate-spin" />
                    Contacting the authority…
                  </>
                ) : (
                  <>
                    <StampIcon />
                    Add timestamp
                  </>
                )}
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Witness</CardTitle>
              <CardDescription>
                A witness is a co-signature from someone who saw this version. A witness from the
                owner adds no independence.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              <Button
                type="button"
                variant="outline"
                onClick={doAttachWitness}
                disabled={busy !== null}
                className="h-10 w-full justify-start sm:h-8"
              >
                {busy === "attach-witness" ? (
                  <RefreshCwIcon className="animate-spin" />
                ) : (
                  <UserRoundCheckIcon />
                )}
                Attach a witness file…
              </Button>
              <Button
                type="button"
                variant="outline"
                onClick={doCreateWitness}
                disabled={busy !== null}
                className="h-10 w-full justify-start sm:h-8"
              >
                {busy === "create-witness" ? (
                  <RefreshCwIcon className="animate-spin" />
                ) : (
                  <PenLineIcon />
                )}
                Create a witness file for this version…
              </Button>
              <p className="text-xs text-muted-foreground">
                Witnesses are just key fingerprints — trust only witnesses you know personally.
              </p>
            </CardContent>
          </Card>
        </div>

        <Card className="xl:col-span-2">
          <CardHeader>
            <CardTitle>More timestamp actions</CardTitle>
            <CardDescription>
              Use these when a calendar never answered or when you want to commit to the evidence
              collected so far.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2 sm:flex-row">
            <Button
              type="button"
              variant="outline"
              onClick={doResubmit}
              disabled={busy !== null}
              className="h-10 sm:h-8"
            >
              {busy === "resubmit" ? <RefreshCwIcon className="animate-spin" /> : <SendIcon />}
              Submit again
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={doRenew}
              disabled={busy !== null}
              className="h-10 sm:h-8"
            >
              {busy === "renew" ? <RefreshCwIcon className="animate-spin" /> : <TimerIcon />}
              Renew and submit
            </Button>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
