import { useMemo, useState } from "react"
import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  ArrowRightIcon,
  KeyRoundIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
} from "lucide-react"
import { CopyTextButton } from "@/components/copy-button"
import { PasswordInput } from "@/components/password-input"
import { PublicShell } from "@/components/public-shell"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { api, toCmdError, type CreateResult } from "@/lib/api"
import { svgDataUrl } from "@/lib/qr"
import { cn } from "@/lib/utils"

const MIN_PASSPHRASE = 10
const CHECK_COUNT = 4

type Step = "passphrase" | "words" | "check" | "fingerprint"

const STEP_INFO: { id: Step; label: string; desc: string }[] = [
  { id: "passphrase", label: "Passphrase", desc: "Unlocks the vault on this device. Never stored or sent." },
  { id: "words", label: "24 words", desc: "Shown once. Write them on paper, in order." },
  { id: "check", label: "Check", desc: "Confirm four random words from your paper copy." },
  { id: "fingerprint", label: "Fingerprint", desc: "Share it with your verifier before work starts." },
]

function pickPositions(): number[] {
  const pool = Array.from({ length: 24 }, (_, i) => i)
  for (let i = pool.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1))
    ;[pool[i], pool[j]] = [pool[j], pool[i]]
  }
  return pool.slice(0, CHECK_COUNT).sort((a, b) => a - b)
}

export function OnboardingScreen({
  onDone,
  onBack,
}: {
  onDone: () => Promise<void> | void
  onBack: () => void
}) {
  const [step, setStep] = useState<Step>("passphrase")
  const [passphrase, setPassphrase] = useState("")
  const [confirm, setConfirm] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [created, setCreated] = useState<CreateResult | null>(null)
  const [wordsAck, setWordsAck] = useState(false)
  const [positions, setPositions] = useState<number[]>([])
  const [answers, setAnswers] = useState<string[]>([])
  const [checkError, setCheckError] = useState<string | null>(null)

  const words = useMemo(() => (created ? created.words.split(" ") : []), [created])
  const passLength = [...passphrase].length
  const tooShort = passLength > 0 && passLength < MIN_PASSPHRASE
  const mismatch = confirm.length > 0 && confirm !== passphrase
  const canCreate = passLength >= MIN_PASSPHRASE && passphrase === confirm && !busy

  async function createIdentity() {
    if (!canCreate) return
    setBusy(true)
    setError(null)
    try {
      const result = await api.createVault(passphrase)
      setPassphrase("")
      setConfirm("")
      setCreated(result)
      setStep("words")
    } catch (e) {
      setError(toCmdError(e).message)
    } finally {
      setBusy(false)
    }
  }

  function startCheck() {
    setPositions(pickPositions())
    setAnswers(Array(CHECK_COUNT).fill(""))
    setCheckError(null)
    setStep("check")
  }

  function verifyCheck() {
    const ok = positions.every((pos, i) => answers[i]?.trim().toLowerCase() === words[pos])
    if (!ok) {
      setCheckError("Those words don't match. Check your written list and try again.")
      return
    }
    setCheckError(null)
    setStep("fingerprint")
  }

  async function finish() {
    setCreated(null)
    setAnswers([])
    await onDone()
  }

  return (
    <PublicShell width="max-w-7xl">
      <div className="grid items-start gap-3 lg:grid-cols-[minmax(0,250px)_minmax(0,1fr)]">
        <aside className="hidden rounded-2xl bg-gradient-to-br from-primary/12 via-primary/5 to-transparent p-4 ring-1 ring-primary/15 lg:flex lg:flex-col lg:gap-4">
          <div>
            <div className="text-xs font-medium tracking-wide text-primary uppercase">New identity</div>
            <h2 className="mt-1 text-lg leading-snug font-semibold tracking-tight">
              Four small steps, done once.
            </h2>
          </div>
          <ol className="space-y-1.5" aria-label="Progress steps">
            {STEP_INFO.map((info, index) => {
              const order: Step[] = STEP_INFO.map((entry) => entry.id)
              const current = order.indexOf(step)
              const state = index < current ? "done" : index === current ? "current" : "todo"
              return (
                <li
                  key={info.id}
                  className={cn(
                    "flex gap-2.5 rounded-xl p-2 ring-1 transition-colors",
                    state === "current" ? "bg-card/80 ring-primary/20" : "ring-transparent"
                  )}
                >
                  <span
                    className={cn(
                      "grid size-5 shrink-0 place-items-center rounded-full text-[10px] font-semibold",
                      state === "current"
                        ? "bg-gradient-to-br from-primary to-primary/75 text-primary-foreground shadow-sm shadow-primary/30"
                        : state === "done"
                          ? "bg-primary/15 text-primary"
                          : "bg-muted text-muted-foreground"
                    )}
                  >
                    {index + 1}
                  </span>
                  <span className="min-w-0">
                    <span
                      className={cn(
                        "block text-[13px] font-medium",
                        state === "todo" ? "text-muted-foreground" : "text-foreground"
                      )}
                    >
                      {info.label}
                    </span>
                    <span className="block text-[11px] leading-relaxed text-muted-foreground">
                      {info.desc}
                    </span>
                  </span>
                </li>
              )
            })}
          </ol>
          <div className="mt-auto rounded-xl bg-muted/50 p-2.5 text-[11px] leading-relaxed text-muted-foreground">
            The 24 words are shown once and never stored. There is no password reset.
          </div>
        </aside>
        <div className="min-w-0">
        <ol className="mb-4 flex items-center gap-2 px-1 text-xs font-medium text-muted-foreground lg:hidden" aria-label="Progress">
          {(
            [
              ["passphrase", "Passphrase"],
              ["words", "24 words"],
              ["check", "Check"],
              ["fingerprint", "Fingerprint"],
            ] as [Step, string][]
          ).map(([id, label], index) => {
            const order: Step[] = ["passphrase", "words", "check", "fingerprint"]
            const current = order.indexOf(step)
            const state = index < current ? "done" : index === current ? "current" : "todo"
            return (
              <li key={id} className="flex flex-1 items-center gap-2">
                <span
                  className={
                    "grid size-5 shrink-0 place-items-center rounded-full text-[10px] " +
                    (state === "current"
                      ? "bg-primary text-primary-foreground"
                      : state === "done"
                        ? "bg-primary/15 text-primary"
                        : "bg-muted text-muted-foreground")
                  }
                >
                  {index + 1}
                </span>
                <span className={state === "current" ? "whitespace-nowrap text-foreground" : "hidden sm:inline"}>{label}</span>
                {index < 3 && <span className="h-px flex-1 bg-border" aria-hidden />}
              </li>
            )
          })}
        </ol>

        {step === "passphrase" && (
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2 text-primary">
                <KeyRoundIcon className="size-4" />
                <span className="text-xs font-medium tracking-wide uppercase">New identity</span>
              </div>
              <CardTitle className="text-lg">Choose a passphrase</CardTitle>
              <CardDescription>
                It unlocks your vault on this device. Use at least {MIN_PASSPHRASE} characters and
                something you have not used elsewhere. It is never stored or sent anywhere.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3.5">
              <div className="grid gap-3.5 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="new-passphrase">Passphrase</Label>
                <PasswordInput
                  id="new-passphrase"
                  value={passphrase}
                  onChange={setPassphrase}
                  autoComplete="new-password"
                  autoFocus
                  disabled={busy}
                  invalid={tooShort}
                  placeholder={`At least ${MIN_PASSPHRASE} characters`}
                />
                <p className="text-xs text-muted-foreground">
                  {passLength}/{MIN_PASSPHRASE} characters minimum
                  {tooShort ? " — too short" : ""}
                </p>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="confirm-passphrase">Repeat passphrase</Label>
                <PasswordInput
                  id="confirm-passphrase"
                  value={confirm}
                  onChange={setConfirm}
                  autoComplete="new-password"
                  disabled={busy}
                  invalid={mismatch}
                  onEnter={createIdentity}
                  placeholder="Type it again"
                />
                {mismatch && <p className="text-xs text-destructive">The two passphrases differ.</p>}
              </div>
              </div>
              {error && (
                <Alert variant="destructive">
                  <AlertTriangleIcon />
                  <AlertTitle>Could not create the identity</AlertTitle>
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}
              <Alert>
                <AlertTriangleIcon />
                <AlertTitle>There is no password reset</AlertTitle>
                <AlertDescription>
                  Next you will write down 24 recovery words. Without them, a lost passphrase or a
                  lost device cannot be recovered.
                </AlertDescription>
              </Alert>
              <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-between">
                <Button type="button" variant="ghost" onClick={onBack} disabled={busy}>
                  <ArrowLeftIcon />
                  Back
                </Button>
                <Button type="button" onClick={createIdentity} disabled={!canCreate} className="h-9 sm:h-8">
                  {busy ? (
                    <>
                      <RefreshCwIcon className="animate-spin" />
                      Creating your identity…
                    </>
                  ) : (
                    <>
                      Create identity
                      <ArrowRightIcon />
                    </>
                  )}
                </Button>
              </div>
            </CardContent>
          </Card>
        )}

        {step === "words" && created && (
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Write down these 24 words</CardTitle>
              <CardDescription>
                They are shown once and never stored on this device. Write them on paper, in order,
                and keep them somewhere safe and separate from this device.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3.5">
              <Alert>
                <AlertTriangleIcon />
                <AlertTitle>Shown only now — no copy button on purpose</AlertTitle>
                <AlertDescription>
                  Anyone who has these words can control your identity. Never type them into a
                  website, and never share them with a verifier.
                </AlertDescription>
              </Alert>
              <ol
                className="grid grid-cols-2 gap-1.5 rounded-xl border bg-muted/40 p-2 select-none sm:grid-cols-3 sm:p-3 md:grid-cols-4 xl:grid-cols-6"
                onCopy={(event) => event.preventDefault()}
                aria-label="Recovery words"
              >
                {words.map((word, index) => (
                  <li
                    key={index}
                    className="flex items-baseline gap-2 rounded-lg bg-background px-2.5 py-1.5 text-sm ring-1 ring-border"
                  >
                    <span className="w-5 shrink-0 text-right font-mono text-[11px] text-muted-foreground">
                      {index + 1}
                    </span>
                    <span className="font-medium">{word}</span>
                  </li>
                ))}
              </ol>
              <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-sm">
                <Checkbox
                  checked={wordsAck}
                  onCheckedChange={(checked) => setWordsAck(checked === true)}
                  className="mt-0.5"
                />
                <span>I have written down all 24 words on paper and stored them safely.</span>
              </label>
              <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-between">
                <Button type="button" variant="ghost" onClick={() => setStep("passphrase")}>
                  <ArrowLeftIcon />
                  Back
                </Button>
                <Button
                  type="button"
                  onClick={startCheck}
                  disabled={!wordsAck}
                  className="h-9 sm:h-8"
                >
                  Next: confirm your words
                  <ArrowRightIcon />
                </Button>
              </div>
            </CardContent>
          </Card>
        )}

        {step === "check" && created && (
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Confirm your written words</CardTitle>
              <CardDescription>
                Type the words at these positions exactly as you wrote them. This checks your paper
                copy, not your memory.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3.5">
              <div className="grid gap-3 sm:grid-cols-2">
                {positions.map((pos, i) => (
                  <div key={pos} className="space-y-1.5">
                    <Label htmlFor={`word-check-${pos}`}>Word #{pos + 1}</Label>
                    <Input
                      id={`word-check-${pos}`}
                      value={answers[i] ?? ""}
                      onChange={(event) => {
                        const next = [...answers]
                        next[i] = event.target.value
                        setAnswers(next)
                      }}
                      autoComplete="off"
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      className="h-9 text-base sm:text-sm"
                      placeholder="Type the word"
                    />
                  </div>
                ))}
              </div>
              {checkError && (
                <Alert variant="destructive">
                  <AlertTriangleIcon />
                  <AlertTitle>Not quite</AlertTitle>
                  <AlertDescription>{checkError}</AlertDescription>
                </Alert>
              )}
              <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-between">
                <Button type="button" variant="ghost" onClick={() => setStep("words")}>
                  <ArrowLeftIcon />
                  Show the words again
                </Button>
                <Button type="button" onClick={verifyCheck} className="h-9 sm:h-8">
                  Verify words
                  <ArrowRightIcon />
                </Button>
              </div>
            </CardContent>
          </Card>
        )}

        {step === "fingerprint" && created && (
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2 text-primary">
                <ShieldCheckIcon className="size-4" />
                <span className="text-xs font-medium tracking-wide uppercase">Identity ready</span>
              </div>
              <CardTitle className="text-lg">Give this to your verifier now</CardTitle>
              <CardDescription>
                Your verifier enters this fingerprint when checking your bundles. Sharing it before
                work starts is what ties the proof to you — anyone can register files, but only you
                can sign with this identity.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-5">
              <div className="flex flex-col items-center gap-4 rounded-xl border bg-muted/30 p-4 sm:flex-row sm:items-start sm:p-5">
                <img
                  src={svgDataUrl(created.qr_svg)}
                  alt="QR code of your fingerprint"
                  width={176}
                  height={176}
                  className="size-44 shrink-0 rounded-xl bg-white p-2 ring-1 ring-border"
                />
                <div className="min-w-0 flex-1 space-y-2 text-center sm:text-left">
                  <div className="text-xs font-medium text-muted-foreground">Identity fingerprint</div>
                  <p className="rounded-lg bg-background px-3 py-2 font-mono text-[13px] leading-relaxed break-all ring-1 ring-border select-all">
                    {created.fingerprint}
                  </p>
                  <div className="flex justify-center sm:justify-start">
                    <CopyTextButton value={created.fingerprint} label="Copy fingerprint" />
                  </div>
                </div>
              </div>
              <Alert>
                <AlertTriangleIcon />
                <AlertTitle>Save your 24 words before continuing</AlertTitle>
                <AlertDescription>
                  They are erased from this screen when you continue and are never stored on this
                  device. If both the words and this device are lost, the identity is gone.
                </AlertDescription>
              </Alert>
              <Button type="button" onClick={finish} className="h-9 w-full sm:h-9">
                I have saved my words — continue
                <ArrowRightIcon />
              </Button>
            </CardContent>
          </Card>
        )}
        </div>
      </div>
    </PublicShell>
  )
}
