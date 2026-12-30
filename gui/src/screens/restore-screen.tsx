import { useState } from "react"
import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  FileArchiveIcon,
  FingerprintIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
  XIcon,
} from "lucide-react"
import { PasswordInput } from "@/components/password-input"
import { PublicShell } from "@/components/public-shell"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import { api, toCmdError, type Picked } from "@/lib/api"
import { pickOpenFile } from "@/lib/files"

const MIN_PASSPHRASE = 10

export function RestoreScreen({
  platform,
  replaceExisting,
  onBack,
  onDone,
}: {
  platform: string
  replaceExisting: boolean
  onBack: () => void
  onDone: () => Promise<void> | void
}) {
  const [file, setFile] = useState<Picked | null>(null)
  const [words, setWords] = useState("")
  const [passphrase, setPassphrase] = useState("")
  const [confirm, setConfirm] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const wordCount = words.trim() ? words.trim().split(/\s+/).length : 0
  const passLength = [...passphrase].length
  const tooShort = passLength > 0 && passLength < MIN_PASSPHRASE
  const mismatch = confirm.length > 0 && confirm !== passphrase
  const canSubmit =
    file !== null &&
    wordCount === 24 &&
    passLength >= MIN_PASSPHRASE &&
    passphrase === confirm &&
    !busy

  async function chooseFile() {
    try {
      const picked = await pickOpenFile(platform, {
        title: "Choose a ProofCore backup",
        filters: [{ name: "ProofCore backup", extensions: ["bin", "backup", "psbk"] }, { name: "All files", extensions: ["*"] }],
      })
      if (picked) setFile(picked)
    } catch (e) {
      setError(toCmdError(e).message)
    }
  }

  async function restore() {
    if (!file || !canSubmit) return
    setBusy(true)
    setError(null)
    try {
      await api.restoreBackup(file.location, words, passphrase, replaceExisting)
      setWords("")
      setPassphrase("")
      setConfirm("")
      await onDone()
    } catch (e) {
      setError(toCmdError(e).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <PublicShell width="max-w-7xl">
      <div className="flex flex-1 items-center justify-center py-1">
        <div className="grid w-full items-stretch gap-3 lg:grid-cols-[1.05fr_minmax(0,0.95fr)]">
          <aside className="relative hidden overflow-hidden rounded-2xl bg-gradient-to-br from-primary/15 via-primary/5 to-transparent p-6 ring-1 ring-primary/15 lg:flex lg:flex-col lg:justify-between">
            <div
              aria-hidden
              className="pointer-events-none absolute -top-16 -right-16 size-64 rounded-full bg-primary/15 blur-3xl"
            />
            <div className="relative space-y-4">
              <div className="grid size-11 place-items-center rounded-2xl bg-gradient-to-br from-primary to-primary/70 text-primary-foreground shadow-md shadow-primary/25 ring-1 ring-primary/40 ring-inset">
                <RotateCcwIcon className="size-5" />
              </div>
              <div>
                <h2 className="text-2xl leading-tight font-semibold tracking-tight">
                  Bring your identity back from a backup.
                </h2>
                <p className="mt-2 max-w-md text-sm leading-relaxed text-muted-foreground">
                  You need the encrypted backup file and your 24 recovery words. Restoring works on
                  a new device and keeps the same fingerprint.
                </p>
              </div>
              <ul className="space-y-2.5 text-sm">
                <li className="flex items-start gap-2">
                  <ShieldCheckIcon className="mt-0.5 size-4 shrink-0 text-primary" />
                  <span>The backup is encrypted with your 24 words only — keep both safe.</span>
                </li>
                <li className="flex items-start gap-2">
                  <FingerprintIcon className="mt-0.5 size-4 shrink-0 text-primary" />
                  <span>Your fingerprint stays the same; verifiers recognise the same identity.</span>
                </li>
                <li className="flex items-start gap-2">
                  <FileArchiveIcon className="mt-0.5 size-4 shrink-0 text-primary" />
                  <span>A fresh device key is created for this device.</span>
                </li>
              </ul>
            </div>
            <p className="relative text-xs text-muted-foreground">
              Without the 24 words the backup cannot be opened.
            </p>
          </aside>
          <div className="flex flex-col justify-center">
        <Card className="bg-card/90 backdrop-blur">
          <CardHeader>
            <CardTitle className="text-lg">Restore from backup</CardTitle>
            <CardDescription>
              A backup is encrypted with your 24 recovery words only. Restoring creates a fresh
              device key for this device; the recovered identity keeps the same fingerprint.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3.5">
            {replaceExisting && (
              <Alert>
                <AlertTriangleIcon />
                <AlertTitle>This replaces the identity on this device</AlertTitle>
                <AlertDescription>
                  Your current vault folder is kept aside as an encrypted <code>vault.previous-…</code>{" "}
                  folder — it is not deleted, and it still needs its old passphrase to open.
                </AlertDescription>
              </Alert>
            )}

            <div className="space-y-1.5">
              <Label>Backup file</Label>
              {file ? (
                <div className="flex items-center gap-2 rounded-lg border bg-muted/40 px-3 py-2">
                  <FileArchiveIcon className="size-4 shrink-0 text-muted-foreground" />
                  <bdi className="min-w-0 flex-1 truncate text-sm">{file.name}</bdi>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    onClick={() => setFile(null)}
                    aria-label="Remove chosen backup file"
                    disabled={busy}
                  >
                    <XIcon />
                  </Button>
                </div>
              ) : (
                <Button type="button" variant="outline" onClick={chooseFile} disabled={busy} className="h-9 w-full sm:h-8 sm:w-auto">
                  <FileArchiveIcon />
                  Choose backup file…
                </Button>
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="restore-words">24 recovery words</Label>
              <Textarea
                id="restore-words"
                value={words}
                onChange={(event) => setWords(event.target.value)}
                rows={3}
                spellCheck={false}
                autoComplete="off"
                autoCapitalize="none"
                autoCorrect="off"
                disabled={busy}
                placeholder="word1 word2 word3 … word24"
                className="min-h-20 font-mono text-base leading-relaxed sm:text-sm"
              />
              <p className="text-xs text-muted-foreground">
                {wordCount === 24 ? "24 words entered." : `${wordCount} of 24 words.`} They are only
                used to decrypt this backup and are never stored.
              </p>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="restore-passphrase">New passphrase</Label>
                <PasswordInput
                  id="restore-passphrase"
                  value={passphrase}
                  onChange={setPassphrase}
                  autoComplete="new-password"
                  disabled={busy}
                  invalid={tooShort}
                  placeholder={`At least ${MIN_PASSPHRASE} characters`}
                />
                {tooShort && (
                  <p className="text-xs text-destructive">Needs at least {MIN_PASSPHRASE} characters.</p>
                )}
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="restore-confirm">Repeat new passphrase</Label>
                <PasswordInput
                  id="restore-confirm"
                  value={confirm}
                  onChange={setConfirm}
                  autoComplete="new-password"
                  disabled={busy}
                  invalid={mismatch}
                  onEnter={restore}
                />
                {mismatch && <p className="text-xs text-destructive">The two passphrases differ.</p>}
              </div>
            </div>

            {error && (
              <Alert variant="destructive">
                <AlertTriangleIcon />
                <AlertTitle>Could not restore</AlertTitle>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}

            <div className="flex flex-col-reverse gap-2 pt-1 sm:flex-row sm:justify-between">
              <Button type="button" variant="ghost" onClick={onBack} disabled={busy}>
                <ArrowLeftIcon />
                Back
              </Button>
              <Button type="button" onClick={restore} disabled={!canSubmit} className="h-9 sm:h-8">
                {busy ? (
                  <>
                    <RefreshCwIcon className="animate-spin" />
                    Decrypting and restoring…
                  </>
                ) : (
                  <>
                    <RotateCcwIcon />
                    Restore identity
                  </>
                )}
              </Button>
            </div>
          </CardContent>
        </Card>
          </div>
        </div>
      </div>
    </PublicShell>
  )
}
