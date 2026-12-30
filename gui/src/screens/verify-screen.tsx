import { useMemo, useState } from "react"
import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  CheckCircle2Icon,
  ChevronDownIcon,
  CircleHelpIcon,
  ClockIcon,
  FileArchiveIcon,
  FileTextIcon,
  FolderOpenIcon,
  InfoIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  ShieldXIcon,
  XIcon,
} from "lucide-react"
import { CopyButton } from "@/components/copy-button"
import { DateBoth } from "@/components/date-both"
import { PublicShell } from "@/components/public-shell"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import {
  api,
  toCmdError,
  type AppStatus,
  type CmdError,
  type Picked,
  type Report,
  type Verdict,
  type VerifyOutcome,
} from "@/lib/api"
import { pickFolder, pickOpenFile } from "@/lib/files"
import {
  formatBytes,
  isHex64,
  joinPath,
  normalizeHexInput,
  parentDir,
  shortId,
  suggestFolderName,
} from "@/lib/format"
import { cn } from "@/lib/utils"

const VERDICT: Record<
  Verdict,
  {
    title: string
    icon: typeof ShieldCheckIcon
    card: string
    iconWrap: string
    titleText: string
  }
> = {
  VALID: {
    title: "Verified",
    icon: ShieldCheckIcon,
    card: "border-emerald-500/45 bg-emerald-500/[0.06]",
    iconWrap: "bg-gradient-to-br from-emerald-500 to-emerald-700 text-white shadow-sm shadow-emerald-600/25",
    titleText: "text-emerald-700 dark:text-emerald-300",
  },
  PENDING: {
    title: "Pending",
    icon: ClockIcon,
    card: "border-amber-500/45 bg-amber-500/[0.06]",
    iconWrap: "bg-gradient-to-br from-amber-400 to-amber-600 text-white shadow-sm shadow-amber-500/25",
    titleText: "text-amber-700 dark:text-amber-300",
  },
  INVALID: {
    title: "Not valid",
    icon: ShieldXIcon,
    card: "border-destructive/45 bg-destructive/[0.06]",
    iconWrap: "bg-gradient-to-br from-destructive to-destructive/75 text-white shadow-sm shadow-destructive/25",
    titleText: "text-destructive",
  },
  UNVERIFIABLE: {
    title: "Unverifiable",
    icon: CircleHelpIcon,
    card: "border-slate-400/45 bg-slate-500/[0.06]",
    iconWrap: "bg-gradient-to-br from-slate-500 to-slate-700 text-white shadow-sm shadow-slate-600/25",
    titleText: "text-slate-700 dark:text-slate-300",
  },
}

function verdictSubtitle(report: Report, fingerprintGiven: boolean): string {
  switch (report.verdict) {
    case "VALID":
      return "These exact files existed, unchanged, no later than the proven date, and were signed by the identity whose fingerprint you entered."
    case "PENDING":
      return "The bundle carries a timestamp proof, but it is not confirmed deeply enough in Bitcoin yet. This is not verified — check again later."
    case "INVALID":
      return "Do not trust this bundle. At least one check failed; the problems are listed below."
    default:
      return fingerprintGiven
        ? "There is not enough trusted evidence to confirm this bundle. Do not treat it as verified."
        : "No fingerprint was entered, so ownership could not be checked. This bundle is not verified."
  }
}

function FileRow({
  file,
  onRemove,
}: {
  file: Picked
  onRemove: () => void
}) {
  return (
    <li className="flex items-center gap-2 rounded-lg border bg-muted/30 px-3 py-1.5">
      <FileTextIcon className="size-3.5 shrink-0 text-muted-foreground" />
      <bdi className="min-w-0 flex-1 truncate text-sm">{file.name}</bdi>
      <Button type="button" variant="ghost" size="icon-xs" onClick={onRemove} aria-label={`Remove ${file.name}`}>
        <XIcon />
      </Button>
    </li>
  )
}

export function VerifyScreen({
  status,
  onBack,
}: {
  status: AppStatus
  onBack?: () => void
}) {
  const platform = status.platform
  const [bundle, setBundle] = useState<Picked | null>(null)
  const [fingerprint, setFingerprint] = useState("")
  const [headerSource, setHeaderSource] = useState<"online" | "file" | "none">("online")
  const [headersFile, setHeadersFile] = useState<Picked | null>(null)
  const [tsaRoots, setTsaRoots] = useState<Picked[]>([])
  const [revocations, setRevocations] = useState<Picked[]>([])
  const [extract, setExtract] = useState(false)
  const [extractTo, setExtractTo] = useState("")
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<CmdError | null>(null)
  const [outcome, setOutcome] = useState<VerifyOutcome | null>(null)
  const [fingerprintUsed, setFingerprintUsed] = useState<string | null>(null)

  const fingerprintClean = normalizeHexInput(fingerprint)
  const fingerprintBad = fingerprintClean.length > 0 && !isHex64(fingerprintClean)
  const suggestedName = useMemo(() => suggestFolderName(bundle?.name ?? "bundle.zip"), [bundle])

  function defaultExtractPath(picked: Picked): string {
    if (platform === "android") return suggestFolderName(picked.name)
    const parent = parentDir(picked.location)
    return parent ? joinPath(parent, suggestFolderName(picked.name)) : suggestFolderName(picked.name)
  }

  async function chooseBundle() {
    try {
      const picked = await pickOpenFile(platform, {
        title: "Choose a proof bundle",
        filters: [{ name: "Proof bundle", extensions: ["zip"] }, { name: "All files", extensions: ["*"] }],
      })
      if (!picked) return
      setBundle(picked)
      if (extract && !extractTo.trim()) setExtractTo(defaultExtractPath(picked))
      setOutcome(null)
      setError(null)
    } catch (e) {
      setError(toCmdError(e))
    }
  }

  async function chooseHeadersFile() {
    try {
      const picked = await pickOpenFile(platform, {
        title: "Choose a headers file",
        filters: [{ name: "Headers", extensions: ["txt"] }, { name: "All files", extensions: ["*"] }],
      })
      if (picked) setHeadersFile(picked)
    } catch (e) {
      setError(toCmdError(e))
    }
  }

  async function addTsaRoots() {
    try {
      const picked = await pickOpenFile(platform, {
        title: "Choose a TSA root certificate",
        filters: [{ name: "Certificates", extensions: ["pem", "crt", "cer", "der"] }, { name: "All files", extensions: ["*"] }],
      })
      if (picked) {
        setTsaRoots((prev) => (prev.some((p) => p.location === picked.location) ? prev : [...prev, picked]))
      }
    } catch (e) {
      setError(toCmdError(e))
    }
  }

  async function addRevocationFile() {
    try {
      const picked = await pickOpenFile(platform, {
        title: "Choose a revocation file",
        filters: [{ name: "Revocation file", extensions: ["cbor", "rev", "bin"] }, { name: "All files", extensions: ["*"] }],
      })
      if (picked) {
        setRevocations((prev) => (prev.some((p) => p.location === picked.location) ? prev : [...prev, picked]))
      }
    } catch (e) {
      setError(toCmdError(e))
    }
  }

  async function chooseExtractParent() {
    if (platform === "android") return
    try {
      const folder = await pickFolder(platform)
      if (folder) setExtractTo(joinPath(folder.location, suggestedName))
    } catch (e) {
      setError(toCmdError(e))
    }
  }

  async function verify() {
    if (!bundle || busy) return
    setBusy(true)
    setError(null)
    try {
      const res = await api.verifyBundle({
        bundle: bundle.location,
        fingerprint: fingerprint.trim() ? fingerprint : null,
        headerSource,
        headersFile: headerSource === "file" ? (headersFile?.location ?? null) : null,
        tsaRoots: tsaRoots.map((r) => r.location),
        revocations: revocations.map((r) => r.location),
        extractTo: extract ? extractTo.trim() : null,
      })
      setFingerprintUsed(fingerprintClean || null)
      setOutcome(res)
      window.scrollTo({ top: 0, behavior: "smooth" })
    } catch (e) {
      setError(toCmdError(e))
    } finally {
      setBusy(false)
    }
  }

  function reset() {
    setOutcome(null)
    setBundle(null)
    setError(null)
    setExtract(false)
    setExtractTo("")
    setFingerprint("")
    setFingerprintUsed(null)
  }

  const content = outcome ? (
    <VerifyResult
      outcome={outcome}
      fingerprintUsed={fingerprintUsed}
      onReset={reset}
    />
  ) : (
    <div>
      <div className="mb-4 flex flex-col items-center gap-1 text-center">
        <h1 className="text-xl font-semibold tracking-tight sm:text-2xl">Verify</h1>
        <p className="max-w-lg text-[13px] leading-relaxed text-muted-foreground">
          Check a ProofCore bundle someone sent you. Verification needs no passphrase and changes
          nothing on this device. A bundle only counts as verified when every check passes.
        </p>
      </div>

      <form
        className="grid items-start gap-3 lg:grid-cols-2"
        onSubmit={(event) => {
          event.preventDefault()
          void verify()
        }}
      >
        <Card>
          <CardHeader>
            <CardTitle>Bundle</CardTitle>
            <CardDescription>The .zip bundle you received from the owner.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {bundle ? (
              <div className="flex items-center gap-2 rounded-lg border bg-muted/40 px-3 py-2">
                <FileArchiveIcon className="size-4 shrink-0 text-primary" />
                <bdi className="min-w-0 flex-1 truncate text-sm font-medium">{bundle.name}</bdi>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  onClick={() => setBundle(null)}
                  aria-label="Remove chosen bundle"
                  disabled={busy}
                >
                  <XIcon />
                </Button>
              </div>
            ) : (
              <Button type="button" variant="outline" onClick={chooseBundle} disabled={busy} className="h-10 w-full sm:h-8 sm:w-auto">
                <FileArchiveIcon />
                Choose bundle…
              </Button>
            )}

            <div className="space-y-1.5">
              <Label htmlFor="verify-fingerprint">Owner's fingerprint</Label>
              <Input
                id="verify-fingerprint"
                value={fingerprint}
                onChange={(event) => setFingerprint(event.target.value)}
                placeholder="64 hexadecimal characters"
                spellCheck={false}
                autoComplete="off"
                autoCapitalize="none"
                autoCorrect="off"
                disabled={busy}
                aria-invalid={fingerprintBad || undefined}
                className="h-10 font-mono text-base sm:text-sm"
              />
              {fingerprintBad ? (
                <p className="text-xs text-destructive">
                  A fingerprint is 64 hexadecimal characters (0–9, a–f). Spaces, colons and dashes
                  are ignored.
                </p>
              ) : fingerprintClean.length === 0 ? (
                <p className="text-xs text-amber-700 dark:text-amber-300">
                  Without the fingerprint, ownership cannot be checked and the result will be
                  UNVERIFIABLE. Use the fingerprint the owner gave you in advance.
                </p>
              ) : (
                <p className="text-xs text-muted-foreground">Fingerprint format looks right (64 hex characters).</p>
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Block header source</CardTitle>
            <CardDescription>
              Bitcoin proofs are judged only against block headers from a source you choose. The{" "}
              <code>headers.txt</code> inside a bundle cannot prove itself.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <RadioGroup
              value={headerSource}
              onValueChange={(value) => setHeaderSource(value as "online" | "file" | "none")}
              className="gap-2"
            >
              <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-sm">
                <RadioGroupItem value="online" className="mt-0.5" />
                <span>
                  <span className="font-medium">Ask the block explorers online</span>
                  <span className="block text-xs text-muted-foreground">
                    Uses the {status.settings.explorers.length} configured explorers. At least two must
                    agree on every block header.
                  </span>
                </span>
              </label>
              <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-sm">
                <RadioGroupItem value="file" className="mt-0.5" />
                <span className="min-w-0 flex-1">
                  <span className="font-medium">Use a headers file I trust</span>
                  <span className="block text-xs text-muted-foreground">
                    A <code>headers.txt</code> from your own node or an archive you obtained yourself.
                  </span>
                </span>
              </label>
              <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-sm">
                <RadioGroupItem value="none" className="mt-0.5" />
                <span>
                  <span className="font-medium">No header source</span>
                  <span className="block text-xs text-muted-foreground">
                    Check signatures and file contents only. Bitcoin proofs cannot be judged, so the
                    result can never be verified.
                  </span>
                </span>
              </label>
            </RadioGroup>
            {headerSource === "file" && (
              <div className="rounded-lg border bg-muted/30 p-3">
                {headersFile ? (
                  <div className="flex items-center gap-2">
                    <FileTextIcon className="size-4 shrink-0 text-muted-foreground" />
                    <bdi className="min-w-0 flex-1 truncate text-sm">{headersFile.name}</bdi>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      onClick={() => setHeadersFile(null)}
                      aria-label="Remove headers file"
                    >
                      <XIcon />
                    </Button>
                  </div>
                ) : (
                  <Button type="button" variant="outline" size="sm" onClick={chooseHeadersFile}>
                    <FolderOpenIcon />
                    Choose headers file…
                  </Button>
                )}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Extraction</CardTitle>
            <CardDescription>
              Optionally write the verified files into a new folder. Existing folders are never
              overwritten, and only the extracted copies should be opened.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <label className="flex cursor-pointer items-start gap-2.5 text-sm">
              <Checkbox
                checked={extract}
                onCheckedChange={(checked) => {
                  const on = checked === true
                  setExtract(on)
                  if (on && !extractTo.trim() && bundle) setExtractTo(defaultExtractPath(bundle))
                }}
                className="mt-0.5"
              />
              <span>
                <span className="font-medium">Extract files to a new folder</span>
                <span className="block text-xs text-muted-foreground">
                  {platform === "android"
                    ? "On Android the files are written inside ProofCore's private app storage."
                    : "The folder must not exist yet. It is created only if the bundle is not invalid."}
                </span>
              </span>
            </label>
            {extract && (
              <div className="space-y-1.5">
                <Label htmlFor="extract-to">
                  {platform === "android" ? "Folder name in app storage" : "New folder path"}
                </Label>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Input
                    id="extract-to"
                    value={extractTo}
                    onChange={(event) => setExtractTo(event.target.value)}
                    placeholder={platform === "android" ? "bundle-files" : "/path/to/new-folder"}
                    spellCheck={false}
                    autoCapitalize="none"
                    autoCorrect="off"
                    disabled={busy}
                    className="h-10 font-mono text-base sm:text-sm"
                  />
                  {platform !== "android" && (
                    <Button
                      type="button"
                      variant="outline"
                      onClick={chooseExtractParent}
                      disabled={busy}
                      className="h-10 shrink-0 sm:h-8"
                    >
                      <FolderOpenIcon />
                      Choose parent…
                    </Button>
                  )}
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
            <CardHeader>
              <CollapsibleTrigger
                render={<button type="button" className="flex w-full items-start justify-between gap-3 text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/50 rounded-md" />}
              >
                <span className="space-y-1">
                  <CardTitle>Trusted roots and revocations (optional)</CardTitle>
                  <CardDescription>
                    Needed only when the bundle carries an RFC 3161 timestamp, or when the owner
                    sent you a revocation file directly.
                  </CardDescription>
                </span>
                <ChevronDownIcon
                  className={cn("mt-1 size-4 shrink-0 text-muted-foreground transition-transform", advancedOpen && "rotate-180")}
                />
              </CollapsibleTrigger>
            </CardHeader>
            <CollapsibleContent>
              <CardContent className="space-y-3">
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <Label>TSA root certificates</Label>
                    <Button type="button" variant="outline" size="sm" onClick={addTsaRoots} disabled={busy}>
                      <PlusIcon />
                      Add root…
                    </Button>
                  </div>
                  {tsaRoots.length === 0 ? (
                    <p className="text-xs text-muted-foreground">
                      None added. RFC 3161 tokens stay unverifiable without a root you trust.
                    </p>
                  ) : (
                    <ul className="space-y-1.5">
                      {tsaRoots.map((root) => (
                        <FileRow
                          key={root.location}
                          file={root}
                          onRemove={() => setTsaRoots((prev) => prev.filter((r) => r.location !== root.location))}
                        />
                      ))}
                    </ul>
                  )}
                </div>
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <Label>Revocation files from the owner</Label>
                    <Button type="button" variant="outline" size="sm" onClick={addRevocationFile} disabled={busy}>
                      <PlusIcon />
                      Add file…
                    </Button>
                  </div>
                  {revocations.length === 0 ? (
                    <p className="text-xs text-muted-foreground">
                      None added. Revocations work only if the owner sends them to you directly.
                    </p>
                  ) : (
                    <ul className="space-y-1.5">
                      {revocations.map((rev) => (
                        <FileRow
                          key={rev.location}
                          file={rev}
                          onRemove={() => setRevocations((prev) => prev.filter((r) => r.location !== rev.location))}
                        />
                      ))}
                    </ul>
                  )}
                </div>
              </CardContent>
            </CollapsibleContent>
          </Collapsible>
        </Card>

        {error && (
          <Alert variant="destructive" className="lg:col-span-2">
            <AlertTriangleIcon />
            <AlertTitle>Could not verify</AlertTitle>
            <AlertDescription>{error.message}</AlertDescription>
          </Alert>
        )}

        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between lg:col-span-2">
          <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
            <InfoIcon className="mt-0.5 size-3.5 shrink-0" />
            Bundles may carry a copy of <code>verify.py</code>. ProofCore never runs it.
          </p>
          <Button type="submit" disabled={!bundle || busy} className="h-10 px-5 text-sm">
            {busy ? (
              <>
                <RefreshCwIcon className="animate-spin" />
                Verifying…
              </>
            ) : (
              <>
                <ShieldCheckIcon />
                Verify bundle
              </>
            )}
          </Button>
        </div>
      </form>
    </div>
  )

  if (onBack) {
    return (
      <PublicShell width="max-w-7xl" onBack={onBack} backLabel="Back to unlock">
        {content}
      </PublicShell>
    )
  }
  return content
}

function VerifyResult({
  outcome,
  fingerprintUsed,
  onReset,
}: {
  outcome: VerifyOutcome
  fingerprintUsed: string | null
  onReset: () => void
}) {
  const { report, extracted_to } = outcome
  const style = VERDICT[report.verdict]
  const Icon = style.icon
  const identity = report.identity ? normalizeHexInput(report.identity) : null
  const identityMatches = fingerprintUsed !== null && identity !== null && identity === fingerprintUsed

  return (
    <div className="mx-auto w-full max-w-7xl space-y-3">
      <div className="flex flex-col items-center gap-2 text-center">
        <h1 className="text-xl font-semibold tracking-tight sm:text-2xl">Verification result</h1>
        <Button type="button" variant="outline" size="sm" onClick={onReset}>
          <ArrowLeftIcon />
          Verify another
        </Button>
      </div>

      <Card className={cn("overflow-hidden", style.card)}>
        <CardContent className="flex flex-col gap-3 sm:flex-row sm:items-start">
          <div className={cn("grid size-11 shrink-0 place-items-center rounded-xl shadow-sm", style.iconWrap)}>
            <Icon className="size-6" />
          </div>
          <div className="min-w-0 flex-1 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className={cn("text-xl leading-none font-semibold tracking-tight", style.titleText)}>
                {style.title}
              </h2>
              <Badge variant="outline" className="font-mono text-[10px] tracking-wide">
                {report.verdict}
              </Badge>
            </div>
            <p className="text-sm leading-relaxed text-foreground/90">
              {verdictSubtitle(report, fingerprintUsed !== null)}
            </p>
            {report.verdict === "VALID" && report.proven_time && (
              <div className="pt-1">
                <div className="text-xs font-medium text-muted-foreground">Proven to exist no later than</div>
                <div className="mt-0.5 text-base font-medium sm:text-lg">
                  <DateBoth unix={report.proven_time} />
                </div>
                {report.time_source && (
                  <div className="text-xs text-muted-foreground">Source: {report.time_source}</div>
                )}
              </div>
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Details</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-2.5 sm:grid-cols-2">
          <div className="rounded-lg border p-3">
            <div className="text-xs font-medium text-muted-foreground">Proven date</div>
            <div className="mt-1 text-sm">
              {report.proven_time ? (
                <DateBoth unix={report.proven_time} />
              ) : (
                <span className="text-muted-foreground">No proven date</span>
              )}
            </div>
            {report.time_source && (
              <div className="mt-1 text-xs text-muted-foreground">{report.time_source}</div>
            )}
          </div>

          <div className="rounded-lg border p-3">
            <div className="text-xs font-medium text-muted-foreground">Identity</div>
            {identity ? (
              <>
                <div className="mt-1 font-mono text-xs break-all select-all">{identity}</div>
                <div className="mt-1.5 text-xs">
                  {identityMatches ? (
                    <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-300">
                      <CheckCircle2Icon className="size-3.5" />
                      Matches the fingerprint you entered
                    </span>
                  ) : fingerprintUsed === null ? (
                    <span className="text-amber-700 dark:text-amber-300">Not checked — no fingerprint was entered</span>
                  ) : (
                    <span className="font-medium text-destructive">Does not match the fingerprint you entered</span>
                  )}
                </div>
              </>
            ) : (
              <div className="mt-1 text-sm text-muted-foreground">Unknown</div>
            )}
          </div>

          <div className="rounded-lg border p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-muted-foreground">Version ID</span>
              {report.target && <CopyButton value={report.target} label="Copy version ID" />}
            </div>
            <div className="mt-1 font-mono text-xs break-all select-all">
              {report.target ?? "—"}
            </div>
          </div>

          <div className="rounded-lg border p-3">
            <div className="text-xs font-medium text-muted-foreground">Message from the owner</div>
            <p className="mt-1 text-sm break-words whitespace-pre-wrap">
              {report.message.trim() ? (
                <bdi>{report.message}</bdi>
              ) : (
                <span className="text-muted-foreground italic">No message</span>
              )}
            </p>
          </div>

          <div className="rounded-lg border p-3 sm:col-span-2">
            <div className="text-xs font-medium text-muted-foreground">Disclosure</div>
            <p className="mt-1 text-sm">
              {report.files.length} of {report.total_files} file{report.total_files === 1 ? "" : "s"} disclosed
              {report.files.length < report.total_files ? " (partial disclosure)" : ""}.
            </p>
          </div>

          {report.witnesses.length > 0 && (
            <div className="rounded-lg border p-3 sm:col-span-2">
              <div className="text-xs font-medium text-muted-foreground">Witnesses</div>
              <ul className="mt-1.5 space-y-1.5">
                {report.witnesses.map((w, i) => (
                  <li key={i} className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-mono break-all">{shortId(w.identity, 16, 10)}</span>
                    {w.proven_time ? (
                      <span className="text-muted-foreground">
                        proven <DateBoth unix={w.proven_time} />
                      </span>
                    ) : (
                      <span className="text-muted-foreground">no proven time</span>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Files in this bundle</CardTitle>
          <CardDescription>
            {report.files.length === 0
              ? "The bundle did not disclose any files."
              : "Paths and sizes are covered by the signed Merkle root; contents were checked against both hashes."}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {report.files.length > 0 && (
            <ul className="max-h-80 divide-y overflow-y-auto rounded-lg border">
              {report.files.map((file) => (
                <li key={file.path} className="flex items-start gap-2.5 px-3 py-2">
                  <FileTextIcon className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
                  <bdi className="min-w-0 flex-1 text-sm break-all">{file.path}</bdi>
                  <span className="shrink-0 text-xs text-muted-foreground">{formatBytes(file.size)}</span>
                </li>
              ))}
            </ul>
          )}
          {extracted_to ? (
            <div className="rounded-lg border border-primary/30 bg-primary/5 p-3 text-sm">
              <div className="flex items-start gap-2">
                <CheckCircle2Icon className="mt-0.5 size-4 shrink-0 text-primary" />
                <div className="min-w-0">
                  <p className="font-medium">Extracted to a new folder</p>
                  <p className="mt-0.5 font-mono text-xs break-all">
                    <bdi>{extracted_to}</bdi>
                  </p>
                  <p className="mt-1 text-xs text-muted-foreground">
                    Open only these extracted copies, not the originals you received.
                  </p>
                </div>
              </div>
            </div>
          ) : (
            <p className="text-xs text-muted-foreground">
              Files were not extracted. Turn on extraction before verifying to save checked copies
              to a new folder.
            </p>
          )}
        </CardContent>
      </Card>

      <Card className={report.problems.length > 0 ? "border-destructive/40" : undefined}>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            Problems
            <Badge variant={report.problems.length > 0 ? "destructive" : "secondary"}>
              {report.problems.length}
            </Badge>
          </CardTitle>
        </CardHeader>
        <CardContent>
          {report.problems.length === 0 ? (
            <p className="text-sm text-muted-foreground">No problems found.</p>
          ) : (
            <ul className="space-y-2">
              {report.problems.map((problem, i) => (
                <li
                  key={i}
                  className="flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-sm text-destructive"
                >
                  <AlertTriangleIcon className="mt-0.5 size-4 shrink-0" />
                  <bdi className="min-w-0 flex-1 break-words">{problem}</bdi>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            Notes
            <Badge variant="secondary">{report.notes.length}</Badge>
          </CardTitle>
        </CardHeader>
        <CardContent>
          {report.notes.length === 0 ? (
            <p className="text-sm text-muted-foreground">No notes.</p>
          ) : (
            <ul className="space-y-2">
              {report.notes.map((note, i) => (
                <li key={i} className="flex items-start gap-2 rounded-lg border bg-muted/30 px-3 py-2 text-sm">
                  <InfoIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                  <bdi className="min-w-0 flex-1 break-words">{note}</bdi>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <div className="flex justify-center pb-2">
        <Button type="button" variant="outline" onClick={onReset} className="h-10">
          <ArrowLeftIcon />
          Verify another bundle
        </Button>
      </div>
    </div>
  )
}
