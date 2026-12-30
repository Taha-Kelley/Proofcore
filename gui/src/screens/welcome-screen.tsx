import {
  ArrowRightIcon,
  BookOpenTextIcon,
  ClockIcon,
  FileLock2Icon,
  FingerprintIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
} from "lucide-react"
import { PublicShell } from "@/components/public-shell"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"

const POINTS = [
  {
    icon: FileLock2Icon,
    title: "Files stay on your device",
    text: "Your project is hashed and encrypted locally. Only a blinded hash is sent to public timestamp calendars.",
  },
  {
    icon: ClockIcon,
    title: "Time that does not depend on a server",
    text: "Proofs are anchored in Bitcoin and RFC 3161 timestamps, so anyone can check them later with an independent verifier.",
  },
  {
    icon: FingerprintIcon,
    title: "Tied to your identity",
    text: "Give your fingerprint to the verifier in advance. Bundles are signed by a device key certified by that identity.",
  },
]

export function WelcomeScreen({
  onCreate,
  onRestore,
  onGuide,
}: {
  onCreate: () => void
  onRestore: () => void
  onGuide: () => void
}) {
  return (
    <PublicShell width="max-w-7xl" center>
      <div className="relative isolate flex flex-col items-center py-1 text-center">
        <div
          aria-hidden
          className="pointer-events-none absolute top-[-4.5rem] left-1/2 -z-10 h-64 w-[min(92%,46rem)] -translate-x-1/2 rounded-full bg-primary/10 blur-3xl"
        />
        <div className="inline-flex items-center gap-2 rounded-full border border-primary/25 bg-gradient-to-r from-primary/15 to-primary/5 px-3 py-1 text-xs font-medium text-primary shadow-sm shadow-primary/10">
          <ShieldCheckIcon className="size-3.5" />
          Proof that a project existed
        </div>
        <h1 className="mt-3 max-w-2xl bg-gradient-to-b from-foreground via-foreground to-foreground/60 bg-clip-text text-2xl leading-tight font-semibold tracking-tight text-balance text-transparent sm:text-4xl">
          Prove that these exact files existed, unchanged, since a date.
        </h1>
        <p className="mt-3 max-w-xl text-sm leading-relaxed text-muted-foreground sm:text-[15px]">
          ProofCore registers your files on your own device and timestamps a fingerprint of them in
          public. Later, an employer or client can verify the bundle without an account and without
          trusting this app's servers — there are none.
        </p>
        <div className="mt-5 flex w-full max-w-sm flex-col gap-2 sm:max-w-none sm:flex-row sm:justify-center">
          <Button type="button" onClick={onCreate} className="h-10 px-5 text-sm">
            Create an identity
            <ArrowRightIcon />
          </Button>
          <Button type="button" variant="outline" onClick={onRestore} className="h-10 px-5 text-sm">
            <RotateCcwIcon />
            Restore from backup
          </Button>
        </div>
        <Button
          type="button"
          variant="link"
          onClick={onGuide}
          className="mt-1 text-xs text-muted-foreground hover:text-foreground"
        >
          <BookOpenTextIcon />
          See how ProofCore works
        </Button>
      </div>

      <div className="mt-5 grid gap-2.5 sm:grid-cols-3">
        {POINTS.map((point) => (
          <Card
            key={point.title}
            size="sm"
            className="bg-card/80 backdrop-blur transition-all duration-200 hover:-translate-y-0.5 hover:shadow-md hover:ring-primary/20"
          >
            <CardContent className="space-y-1.5 p-3 text-left">
              <div className="grid size-8 place-items-center rounded-lg bg-gradient-to-br from-primary/15 to-primary/5 text-primary ring-1 ring-primary/15">
                <point.icon className="size-4" />
              </div>
              <h2 className="text-[13px] font-semibold">{point.title}</h2>
              <p className="text-[13px] leading-relaxed text-muted-foreground">{point.text}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      <p className="mx-auto mt-5 max-w-xl text-center text-[11px] leading-relaxed text-muted-foreground">
        What a proof does not say: it is not authorship, and not a creation date — only that these
        files existed no later than the proven time, signed with your identity.
      </p>
    </PublicShell>
  )
}
