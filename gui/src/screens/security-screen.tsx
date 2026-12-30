import { useCallback, useEffect, useState } from "react"
import {
  AlertTriangleIcon,
  CheckCircle2Icon,
  DownloadIcon,
  InfoIcon,
  KeyRoundIcon,
  LaptopIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react"
import { CopyTextButton } from "@/components/copy-button"
import { DateBoth } from "@/components/date-both"
import { PageHeader } from "@/components/page-header"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import { Textarea } from "@/components/ui/textarea"
import { api, toCmdError, type AppStatus, type DeviceInfo } from "@/lib/api"
import { pickSave } from "@/lib/files"
import { shortId } from "@/lib/format"
import { svgDataUrl } from "@/lib/qr"
import { toast } from "sonner"

export function SecurityScreen({
  status,
  onStatusRefresh,
}: {
  status: AppStatus
  onStatusRefresh: () => Promise<void>
}) {
  const platform = status.platform

  const [devices, setDevices] = useState<DeviceInfo[] | null>(null)
  const [devicesError, setDevicesError] = useState<string | null>(null)
  const [backupBusy, setBackupBusy] = useState(false)
  const [backupSaved, setBackupSaved] = useState<{
    location: string
    bytes: number
    warnings: string[]
  } | null>(null)
  const [checkBusy, setCheckBusy] = useState(false)
  const [checkIssues, setCheckIssues] = useState<string[] | null>(null)
  const [checkError, setCheckError] = useState<string | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<DeviceInfo | null>(null)
  const [revokeWords, setRevokeWords] = useState("")
  const [revokeBusy, setRevokeBusy] = useState(false)
  const [revokeError, setRevokeError] = useState<string | null>(null)
  const [revoking, setRevoking] = useState<string | null>(null)

  const [explorers, setExplorers] = useState<string[]>(status.settings.explorers)
  const [calendars, setCalendars] = useState<string[]>(status.settings.calendars)
  const [settingsBusy, setSettingsBusy] = useState(false)
  const [settingsError, setSettingsError] = useState<string | null>(null)
  const [settingsSaved, setSettingsSaved] = useState(false)

  const loadDevices = useCallback(async () => {
    try {
      const list = await api.listDevices()
      setDevices(list)
      setDevicesError(null)
    } catch (e) {
      setDevicesError(toCmdError(e).message)
    }
  }, [])

  useEffect(() => {
    let alive = true
    void (async () => {
      try {
        const list = await api.listDevices()
        if (alive) {
          setDevices(list)
          setDevicesError(null)
        }
      } catch (e) {
        if (alive) setDevicesError(toCmdError(e).message)
      }
    })()
    return () => {
      alive = false
    }
  }, [])

  const settingsDirty =
    JSON.stringify(explorers) !== JSON.stringify(status.settings.explorers) ||
    JSON.stringify(calendars) !== JSON.stringify(status.settings.calendars)
  const explorersTooFew = explorers.filter((e) => e.trim()).length < 2
  const calendarsEmpty = calendars.filter((c) => c.trim()).length === 0

  async function saveBackup() {
    try {
      const location = await pickSave(platform, {
        title: "Save encrypted backup",
        suggestedName: `proofcore-backup-${new Date().toISOString().slice(0, 10)}.bin`,
        filters: [{ name: "ProofCore backup", extensions: ["bin"] }],
        mime: "application/octet-stream",
      })
      if (!location) return
      setBackupBusy(true)
      try {
        const saved = await api.exportBackup(location)
        const warnings = saved.warnings ?? []
        setBackupSaved({ location: saved.location, bytes: saved.bytes, warnings })
        if (warnings.length === 0) {
          toast.success("Encrypted backup saved.")
        } else {
          toast.warning("Backup saved, but some stored data could not be read.")
        }
      } catch (e) {
        toast.error(toCmdError(e).message)
      } finally {
        setBackupBusy(false)
      }
    } catch (e) {
      toast.error(toCmdError(e).message)
    }
  }

  async function checkData() {
    setCheckBusy(true)
    setCheckError(null)
    try {
      const issues = await api.checkVault(true)
      setCheckIssues(issues)
      if (issues.length === 0) {
        toast.success("No damage found in your vault.")
      } else {
        toast.warning(`${issues.length} issue${issues.length === 1 ? "" : "s"} found in your vault.`)
      }
    } catch (e) {
      setCheckError(toCmdError(e).message)
    } finally {
      setCheckBusy(false)
    }
  }

  function openRevoke(device: DeviceInfo) {
    setRevokeWords("")
    setRevokeError(null)
    setRevokeTarget(device)
  }

  async function confirmRevoke() {
    if (!revokeTarget || revokeBusy) return
    if (revokeWords.trim().split(/\s+/).filter(Boolean).length !== 24) {
      setRevokeError("Enter all 24 recovery words, separated by spaces.")
      return
    }
    try {
      const location = await pickSave(platform, {
        title: "Save revocation file",
        suggestedName: `revocation-${revokeTarget.id.slice(0, 8)}.cbor`,
        filters: [{ name: "Revocation file", extensions: ["cbor"] }],
        mime: "application/octet-stream",
      })
      if (!location) return
      setRevokeBusy(true)
      setRevokeError(null)
      try {
        await api.revokeDevice(revokeWords, revokeTarget.id, location)
        setRevokeWords("")
        setRevokeTarget(null)
        toast.success("Device revoked. Send the revocation file to everyone who verifies for you.")
        await loadDevices()
        await onStatusRefresh()
      } catch (e) {
        setRevokeError(toCmdError(e).message)
      } finally {
        setRevokeBusy(false)
      }
    } catch (e) {
      setRevokeError(toCmdError(e).message)
    }
  }

  async function saveRevocationFile(device: DeviceInfo) {
    try {
      const location = await pickSave(platform, {
        title: "Save revocation file",
        suggestedName: `revocation-${device.id.slice(0, 8)}.cbor`,
        filters: [{ name: "Revocation file", extensions: ["cbor"] }],
        mime: "application/octet-stream",
      })
      if (!location) return
      setRevoking(device.id)
      try {
        await api.saveRevocationFile(device.id, location)
        toast.success("Revocation file saved. Send it to your verifiers.")
      } catch (e) {
        toast.error(toCmdError(e).message)
      } finally {
        setRevoking(null)
      }
    } catch (e) {
      toast.error(toCmdError(e).message)
    }
  }

  async function saveAddresses() {
    setSettingsBusy(true)
    setSettingsError(null)
    setSettingsSaved(false)
    try {
      const next = await api.updateSettings(explorers, calendars, status.settings.tsa_url)
      setExplorers(next.explorers)
      setCalendars(next.calendars)
      setSettingsSaved(true)
      toast.success("Addresses saved.")
      await onStatusRefresh()
    } catch (e) {
      setSettingsError(toCmdError(e).message)
    } finally {
      setSettingsBusy(false)
    }
  }

  return (
    <div>
      <PageHeader
        title="Security"
        description="Your identity, encrypted backup, devices, and the timestamp and explorer addresses ProofCore contacts."
      />

      <div className="grid items-start gap-3 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Identity</CardTitle>
            <CardDescription>
              The fingerprint identifies your identity to verifiers. The device ID identifies this
              installation.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 sm:flex-row">
            {status.qr_svg && (
              <img
                src={svgDataUrl(status.qr_svg)}
                alt="QR code of your fingerprint"
                width={144}
                height={144}
                className="size-36 shrink-0 self-center rounded-xl bg-white p-2 ring-1 ring-border sm:self-start"
              />
            )}
            <div className="min-w-0 flex-1 space-y-3">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-muted-foreground">Fingerprint</span>
                  <CopyTextButton value={status.fingerprint ?? ""} label="Copy fingerprint" />
                </div>
                <p className="mt-1 rounded-lg bg-muted/40 px-3 py-2 font-mono text-xs break-all select-all ring-1 ring-border">
                  {status.fingerprint}
                </p>
              </div>
              <div className="grid gap-2 text-xs sm:grid-cols-2">
                <div className="rounded-lg border p-2.5">
                  <div className="text-muted-foreground">Device ID</div>
                  <div className="mt-0.5 font-mono break-all">{status.device_id}</div>
                </div>
                <div className="rounded-lg border p-2.5">
                  <div className="text-muted-foreground">Vault folder (private app data)</div>
                  <div className="mt-0.5 break-all">
                    <bdi>{status.vault_dir}</bdi>
                  </div>
                </div>
              </div>
              <p className="text-xs text-muted-foreground">
                ProofCore {status.app_version} · {platform === "android" ? "Android" : platform === "windows" ? "Windows" : platform === "macos" ? "macOS" : platform === "linux" ? "Linux" : platform}
              </p>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Encrypted backup</CardTitle>
            <CardDescription>
              The backup contains every project, proof and block header, encrypted with your 24
              recovery words only. Device keys are never included.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <Alert className="border-amber-500/40 bg-amber-500/5">
              <AlertTriangleIcon className="text-amber-600 dark:text-amber-400" />
              <AlertTitle>Keep the backup and your words safe</AlertTitle>
              <AlertDescription>
                Anyone who has the backup file and your 24 words can read your vault. Without the
                words the backup cannot be opened. The backup key never changes, so someone who
                once unlocked your vault can still read older backups.
              </AlertDescription>
            </Alert>
            {backupSaved && backupSaved.warnings.length > 0 && (
              <Alert className="border-amber-500/40 bg-amber-500/5">
                <AlertTriangleIcon className="text-amber-600 dark:text-amber-400" />
                <AlertTitle>Backup incomplete</AlertTitle>
                <AlertDescription>
                  <p>These stored items could not be read and are not in the backup:</p>
                  <ul className="mt-1 list-disc space-y-0.5 pl-4">
                    {backupSaved.warnings.map((warning) => (
                      <li key={warning} className="break-words">
                        {warning}
                      </li>
                    ))}
                  </ul>
                  <p className="mt-2 font-mono text-xs break-all">
                    <bdi>{backupSaved.location}</bdi>
                  </p>
                </AlertDescription>
              </Alert>
            )}
            {backupSaved && backupSaved.warnings.length === 0 && (
              <div className="flex items-start gap-2 rounded-lg border border-primary/30 bg-primary/5 p-3 text-sm">
                <CheckCircle2Icon className="mt-0.5 size-4 shrink-0 text-primary" />
                <div className="min-w-0">
                  <p className="font-medium">Backup saved</p>
                  <p className="mt-0.5 font-mono text-xs break-all">
                    <bdi>{backupSaved.location}</bdi>
                  </p>
                </div>
              </div>
            )}
            <Button type="button" onClick={saveBackup} disabled={backupBusy} className="h-10 w-full sm:h-8 sm:w-auto">
              {backupBusy ? <RefreshCwIcon className="animate-spin" /> : <DownloadIcon />}
              {backupBusy ? "Writing backup…" : "Save encrypted backup…"}
            </Button>
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Vault health</CardTitle>
            <CardDescription>
              Check every stored record, proof, certificate and file copy for damage. Missing or
              damaged data is named, and the rest of the vault stays usable.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {checkError && (
              <Alert variant="destructive">
                <AlertTriangleIcon />
                <AlertTitle>Could not check the vault</AlertTitle>
                <AlertDescription>{checkError}</AlertDescription>
              </Alert>
            )}
            {checkIssues !== null && checkIssues.length === 0 && (
              <div className="flex items-start gap-2 rounded-lg border border-primary/30 bg-primary/5 p-3 text-sm">
                <CheckCircle2Icon className="mt-0.5 size-4 shrink-0 text-primary" />
                <div>
                  <p className="font-medium">No damage found</p>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    Every stored record, proof, certificate and file copy could be read.
                  </p>
                </div>
              </div>
            )}
            {checkIssues !== null && checkIssues.length > 0 && (
              <Alert className="border-amber-500/40 bg-amber-500/5">
                <AlertTriangleIcon className="text-amber-600 dark:text-amber-400" />
                <AlertTitle>
                  {checkIssues.length} issue{checkIssues.length === 1 ? "" : "s"} found
                </AlertTitle>
                <AlertDescription>
                  <ul className="mt-1 list-disc space-y-0.5 pl-4">
                    {checkIssues.map((issue) => (
                      <li key={issue} className="break-words">
                        {issue}
                      </li>
                    ))}
                  </ul>
                </AlertDescription>
              </Alert>
            )}
            <Button
              type="button"
              variant="outline"
              onClick={() => void checkData()}
              disabled={checkBusy}
              className="h-10 w-full sm:h-8 sm:w-auto"
            >
              {checkBusy ? <RefreshCwIcon className="animate-spin" /> : <ShieldCheckIcon />}
              {checkBusy ? "Checking stored data…" : "Check stored data"}
            </Button>
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader>
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="space-y-1">
                <CardTitle>Devices</CardTitle>
                <CardDescription>
                  Every device ever certified for this identity. Revoke a lost device to stop it
                  from signing new versions — verifiers can only apply a revocation file they
                  receive from you.
                </CardDescription>
              </div>
              <Button type="button" variant="outline" size="sm" onClick={() => void loadDevices()}>
                <RefreshCwIcon />
                Refresh
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            {devicesError && (
              <Alert variant="destructive" className="mb-3">
                <AlertTriangleIcon />
                <AlertTitle>Could not load devices</AlertTitle>
                <AlertDescription>{devicesError}</AlertDescription>
              </Alert>
            )}
            {devices === null && !devicesError && (
              <div className="space-y-2">
                <Skeleton className="h-16 w-full" />
                <Skeleton className="h-16 w-full" />
              </div>
            )}
            {devices !== null && devices.length === 0 && (
              <p className="text-sm text-muted-foreground">No devices recorded.</p>
            )}
            {devices !== null && devices.length > 0 && (
              <ul className="space-y-2">
                {devices.map((device) => (
                  <li
                    key={device.id}
                    className="flex flex-col gap-2 rounded-lg border p-3 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="flex min-w-0 items-start gap-2.5">
                      <div className="mt-0.5 grid size-8 shrink-0 place-items-center rounded-lg bg-muted text-muted-foreground">
                        <LaptopIcon className="size-4" />
                      </div>
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono text-xs break-all">{shortId(device.id, 16, 10)}</span>
                          {device.current && (
                            <Badge variant="outline" className="border-primary/35 bg-primary/10 text-primary">
                              This device
                            </Badge>
                          )}
                          {device.revoked && <Badge variant="destructive">Revoked</Badge>}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          Certified <DateBoth unix={device.created} />
                        </div>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2 pl-10 sm:pl-0">
                      {device.revoked ? (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => void saveRevocationFile(device)}
                          disabled={revoking !== null}
                        >
                          {revoking === device.id ? <RefreshCwIcon className="animate-spin" /> : <DownloadIcon />}
                          Save revocation file…
                        </Button>
                      ) : device.current ? (
                        <span className="text-xs text-muted-foreground">In use now</span>
                      ) : (
                        <Button
                          type="button"
                          variant="destructive"
                          size="sm"
                          onClick={() => openRevoke(device)}
                        >
                          <Trash2Icon />
                          Revoke…
                        </Button>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Timestamp calendars and block explorers</CardTitle>
            <CardDescription>
              ProofCore sends blinded digests to these OpenTimestamps calendars and asks these
              explorers about the Bitcoin network. Addresses must use https:// (plain http is only
              allowed for localhost).
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <Label>OpenTimestamps calendars</Label>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setCalendars((prev) => [...prev, ""])}
                  disabled={settingsBusy || calendars.length >= 16}
                >
                  <PlusIcon />
                  Add calendar
                </Button>
              </div>
              {calendars.map((value, index) => (
                <div key={index} className="flex items-center gap-2">
                  <Input
                    value={value}
                    onChange={(event) =>
                      setCalendars((prev) => prev.map((c, i) => (i === index ? event.target.value : c)))
                    }
                    placeholder="https://a.pool.opentimestamps.org"
                    spellCheck={false}
                    autoCapitalize="none"
                    autoCorrect="off"
                    disabled={settingsBusy}
                    aria-label={`Calendar ${index + 1}`}
                    className="h-10 font-mono text-base sm:h-8 sm:text-xs"
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    onClick={() => setCalendars((prev) => prev.filter((_, i) => i !== index))}
                    disabled={settingsBusy || calendars.length <= 1}
                    aria-label={`Remove calendar ${index + 1}`}
                  >
                    <XIcon />
                  </Button>
                </div>
              ))}
              <p className="text-xs text-muted-foreground">
                At least one calendar is required. Each successful submission adds one proof per
                calendar that answers.
              </p>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <Label>Block explorers (Esplora API)</Label>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setExplorers((prev) => [...prev, ""])}
                  disabled={settingsBusy || explorers.length >= 16}
                >
                  <PlusIcon />
                  Add explorer
                </Button>
              </div>
              {explorers.map((value, index) => (
                <div key={index} className="flex items-center gap-2">
                  <Input
                    value={value}
                    onChange={(event) =>
                      setExplorers((prev) => prev.map((e, i) => (i === index ? event.target.value : e)))
                    }
                    placeholder="https://blockstream.info/api"
                    spellCheck={false}
                    autoCapitalize="none"
                    autoCorrect="off"
                    disabled={settingsBusy}
                    aria-label={`Explorer ${index + 1}`}
                    className="h-10 font-mono text-base sm:h-8 sm:text-xs"
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    onClick={() => setExplorers((prev) => prev.filter((_, i) => i !== index))}
                    disabled={settingsBusy || explorers.length <= 2}
                    aria-label={`Remove explorer ${index + 1}`}
                  >
                    <XIcon />
                  </Button>
                </div>
              ))}
              <p className={"text-xs " + (explorersTooFew ? "text-amber-700 dark:text-amber-300" : "text-muted-foreground")}>
                At least two explorers are required; they must agree on block headers, and a single
                disagreeing explorer rejects the header. {explorersTooFew ? "Add at least two." : ""}
              </p>
            </div>

            {settingsError && (
              <Alert variant="destructive">
                <AlertTriangleIcon />
                <AlertTitle>Could not save addresses</AlertTitle>
                <AlertDescription>{settingsError}</AlertDescription>
              </Alert>
            )}
            {settingsSaved && !settingsDirty && (
              <p className="flex items-center gap-1.5 text-xs text-primary">
                <CheckCircle2Icon className="size-3.5" />
                Addresses saved.
              </p>
            )}

            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-end">
              {settingsDirty && (
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => {
                    setExplorers(status.settings.explorers)
                    setCalendars(status.settings.calendars)
                    setSettingsError(null)
                  }}
                  disabled={settingsBusy}
                >
                  Discard changes
                </Button>
              )}
              <Button
                type="button"
                onClick={saveAddresses}
                disabled={settingsBusy || !settingsDirty || explorersTooFew || calendarsEmpty}
                className="h-10 sm:h-8"
              >
                {settingsBusy ? <RefreshCwIcon className="animate-spin" /> : <ShieldCheckIcon />}
                Save addresses
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card size="sm" className="lg:col-span-2">
          <CardContent className="space-y-2 text-xs text-muted-foreground">
            <p className="flex items-start gap-2">
              <InfoIcon className="mt-0.5 size-3.5 shrink-0" />
              <span>
                Verification always uses the built-in minimum proof of work (difficulty 1e12) and
                requires 6 Bitcoin confirmations. These limits cannot be lowered in the app.
              </span>
            </p>
            <p className="flex items-start gap-2">
              <KeyRoundIcon className="mt-0.5 size-3.5 shrink-0" />
              <span>
                Your passphrase and 24 words are never stored, logged or sent anywhere. The vault
                locks automatically after a few minutes without activity.
              </span>
            </p>
            <p className="flex items-start gap-2">
              <ShieldCheckIcon className="mt-0.5 size-3.5 shrink-0" />
              <span>
                No telemetry, no ads, no remote scripts and no remote fonts. All cryptography and
                every validity decision happen in Rust.
              </span>
            </p>
          </CardContent>
        </Card>
      </div>

      <Dialog
        open={revokeTarget !== null}
        onOpenChange={(open) => {
          if (!open && !revokeBusy) setRevokeTarget(null)
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Revoke this device?</DialogTitle>
            <DialogDescription>
              Revoking stops device <span className="font-mono">{revokeTarget ? shortId(revokeTarget.id, 12, 8) : ""}</span>{" "}
              from signing new versions. You will save a revocation file to send to everyone who
              verifies your work — verifiers can only apply a revocation they receive.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label htmlFor="revoke-words">Your 24 recovery words</Label>
            <Textarea
              id="revoke-words"
              value={revokeWords}
              onChange={(event) => setRevokeWords(event.target.value)}
              rows={3}
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="none"
              autoCorrect="off"
              disabled={revokeBusy}
              placeholder="word1 word2 word3 … word24"
              className="min-h-20 font-mono text-base leading-relaxed sm:text-sm"
            />
            <p className="text-xs text-muted-foreground">
              Needed to authorize the revocation. Used once for signing and never stored.
            </p>
          </div>
          {revokeError && (
            <Alert variant="destructive">
              <AlertTriangleIcon />
              <AlertTitle>Could not revoke</AlertTitle>
              <AlertDescription>{revokeError}</AlertDescription>
            </Alert>
          )}
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setRevokeTarget(null)}
              disabled={revokeBusy}
            >
              Cancel
            </Button>
            <Button type="button" variant="destructive" onClick={confirmRevoke} disabled={revokeBusy}>
              {revokeBusy ? <RefreshCwIcon className="animate-spin" /> : <Trash2Icon />}
              {revokeBusy ? "Revoking…" : "Save revocation file and revoke"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
