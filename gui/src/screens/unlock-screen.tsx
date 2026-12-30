import { useState } from "react"
import {
  AlertTriangleIcon,
  BadgeCheckIcon,
  BookOpenTextIcon,
  ClockIcon,
  FingerprintIcon,
  LockKeyholeIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
  UnlockIcon,
} from "lucide-react"
import { PasswordInput } from "@/components/password-input"
import { PublicShell } from "@/components/public-shell"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Label } from "@/components/ui/label"
import { api, toCmdError } from "@/lib/api"

export function UnlockScreen({
  onUnlocked,
  onVerify,
  onRestore,
  onGuide,
}: {
  onUnlocked: () => Promise<void> | void
  onVerify: () => void
  onRestore: () => void
  onGuide: () => void
}) {
  const [passphrase, setPassphrase] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function unlock() {
    if (!passphrase || busy) return
    setBusy(true)
    setError(null)
    try {
      await api.unlock(passphrase)
      setPassphrase("")
      await onUnlocked()
    } catch (e) {
      const err = toCmdError(e)
      setError(err.message)
      setPassphrase("")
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
                <LockKeyholeIcon className="size-5" />
              </div>
              <div>
                <h2 className="text-2xl leading-tight font-semibold tracking-tight">
                  Your proof vault, locked on this device.
                </h2>
                <p className="mt-2 max-w-md text-sm leading-relaxed text-muted-foreground">
                  Unlock to register files, export bundles, or manage devices. Everything except
                  verification stays behind your passphrase.
                </p>
              </div>
              <ul className="space-y-2.5 text-sm">
                <li className="flex items-start gap-2">
                  <ShieldCheckIcon className="mt-0.5 size-4 shrink-0 text-primary" />
                  <span>Files are hashed and encrypted locally — only blinded hashes leave.</span>
                </li>
                <li className="flex items-start gap-2">
                  <FingerprintIcon className="mt-0.5 size-4 shrink-0 text-primary" />
                  <span>Your fingerprint ties every proof to this identity.</span>
                </li>
                <li className="flex items-start gap-2">
                  <ClockIcon className="mt-0.5 size-4 shrink-0 text-primary" />
                  <span>Timestamps are anchored in Bitcoin and RFC 3161 authorities.</span>
                </li>
              </ul>
            </div>
            <p className="relative text-xs text-muted-foreground">
              Local-first. No accounts, no servers.
            </p>
          </aside>
          <div className="flex flex-col justify-center">
        <Card className="bg-card/90 backdrop-blur">
          <CardHeader className="justify-items-center text-center">
            <div className="mb-0.5 grid size-10 place-items-center rounded-xl bg-gradient-to-br from-primary/15 to-primary/5 text-primary ring-1 ring-primary/15">
              <LockKeyholeIcon className="size-5" />
            </div>
            <CardTitle className="text-lg">Welcome back</CardTitle>
            <CardDescription className="text-[13px]">
              Enter your passphrase to unlock your identity on this device.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="space-y-1.5">
              <Label htmlFor="unlock-passphrase">Passphrase</Label>
              <PasswordInput
                id="unlock-passphrase"
                value={passphrase}
                onChange={setPassphrase}
                autoComplete="current-password"
                autoFocus
                disabled={busy}
                invalid={error !== null}
                onEnter={unlock}
                placeholder="Your passphrase"
              />
            </div>
            {error && (
              <Alert variant="destructive">
                <AlertTriangleIcon />
                <AlertTitle>Could not unlock</AlertTitle>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            <Button
              type="button"
              onClick={unlock}
              disabled={!passphrase || busy}
              className="h-9 w-full"
            >
              {busy ? (
                <>
                  <RefreshCwIcon className="animate-spin" />
                  Unlocking…
                </>
              ) : (
                <>
                  <UnlockIcon />
                  Unlock
                </>
              )}
            </Button>

            <div className="relative py-0.5 text-center">
              <span className="relative z-10 bg-card px-2 text-xs text-muted-foreground">or</span>
              <span className="absolute inset-x-0 top-1/2 h-px bg-border" aria-hidden />
            </div>

            <Button type="button" variant="outline" onClick={onVerify} className="h-9 w-full">
              <BadgeCheckIcon />
              Verify a bundle without unlocking
            </Button>

            <button
              type="button"
              onClick={onRestore}
              className="flex w-full items-center justify-center gap-1.5 rounded-md py-1 text-xs text-muted-foreground underline-offset-4 transition-colors outline-none hover:text-foreground hover:underline focus-visible:ring-3 focus-visible:ring-ring/50"
            >
              <RotateCcwIcon className="size-3.5" />
              Forgot your passphrase? Restore from backup
            </button>
          </CardContent>
        </Card>
        <p className="mt-3 text-center text-[11px] leading-relaxed text-muted-foreground">
          The vault locks automatically after a few minutes of inactivity. Verification never needs
          your passphrase.
        </p>
        <div className="mt-1 flex justify-center">
          <Button
            type="button"
            variant="link"
            size="sm"
            onClick={onGuide}
            className="text-xs text-muted-foreground hover:text-foreground"
          >
            <BookOpenTextIcon />
            New here? See how ProofCore works
          </Button>
        </div>
          </div>
        </div>
      </div>
    </PublicShell>
  )
}
