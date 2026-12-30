import {
  ArrowRightIcon,
  CircleHelpIcon,
  ClockIcon,
  FilePlus2Icon,
  FingerprintIcon,
  FolderKanbanIcon,
  KeyRoundIcon,
  LockKeyholeIcon,
  PackageOpenIcon,
  ShieldCheckIcon,
  ShieldXIcon,
  TriangleAlertIcon,
} from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { PublicShell } from "@/components/public-shell"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { cn } from "@/lib/utils"

export type GuideTarget = "projects" | "register" | "verify" | "security"

const STEPS: {
  icon: typeof KeyRoundIcon
  title: string
  text: string
  action?: { label: string; target: GuideTarget }
}[] = [
  {
    icon: KeyRoundIcon,
    title: "Create your identity",
    text: "Choose a passphrase and write down 24 recovery words. The words are shown once and never stored. Your fingerprint is how verifiers recognise you.",
  },
  {
    icon: FingerprintIcon,
    title: "Give your fingerprint first",
    text: "Share your fingerprint with the verifier before work starts. Anyone can register files; only you can sign with this identity.",
  },
  {
    icon: FilePlus2Icon,
    title: "Register files or a folder",
    text: "ProofCore hashes and encrypts them on this device. Only a blinded hash is sent to public timestamp calendars — your files never leave the device.",
    action: { label: "Register files", target: "register" },
  },
  {
    icon: ClockIcon,
    title: "Wait for Bitcoin",
    text: "A calendar commits submissions roughly hourly, then the proof needs 6 Bitcoin confirmations. Usually 1–3 hours. ProofCore keeps checking while unlocked; “Check now” on Projects checks immediately.",
    action: { label: "Open projects", target: "projects" },
  },
  {
    icon: PackageOpenIcon,
    title: "Export a bundle",
    text: "From any version, export every file or only the ones the verifier needs. Exported files are not encrypted — the bundle carries the signed record and the timestamp proofs.",
    action: { label: "Open projects", target: "projects" },
  },
  {
    icon: ShieldCheckIcon,
    title: "Let the verifier check it",
    text: "The verifier opens Verify — no account, no passphrase — enters your fingerprint, chooses where block headers come from, and gets one of the four verdicts below.",
    action: { label: "Verify a bundle", target: "verify" },
  },
]

const VERDICTS: {
  icon: typeof ShieldCheckIcon
  title: string
  code: string
  text: string
  row: string
  iconWrap: string
}[] = [
  {
    icon: ShieldCheckIcon,
    title: "Verified",
    code: "VALID",
    text: "These exact files existed, unchanged, signed by the identity whose fingerprint was entered, and the timestamp is confirmed deeply enough in Bitcoin.",
    row: "border-emerald-600/25 bg-emerald-500/10",
    iconWrap: "bg-gradient-to-br from-emerald-500 to-emerald-700 text-white",
  },
  {
    icon: ClockIcon,
    title: "Pending",
    code: "PENDING",
    text: "A timestamp proof exists but is not confirmed deeply enough in Bitcoin yet. This is not verified — check again later.",
    row: "border-amber-500/30 bg-amber-500/10",
    iconWrap: "bg-gradient-to-br from-amber-400 to-amber-600 text-white",
  },
  {
    icon: ShieldXIcon,
    title: "Not valid",
    code: "INVALID",
    text: "At least one check failed, such as changed file content or a wrong fingerprint. Do not trust this bundle.",
    row: "border-destructive/30 bg-destructive/10",
    iconWrap: "bg-gradient-to-br from-destructive to-destructive/75 text-white",
  },
  {
    icon: CircleHelpIcon,
    title: "Unverifiable",
    code: "UNVERIFIABLE",
    text: "There is not enough information to check — for example no fingerprint was entered, or no trusted headers or root were supplied. This is not verified.",
    row: "border-slate-500/30 bg-slate-500/10 dark:border-slate-400/30",
    iconWrap: "bg-gradient-to-br from-slate-500 to-slate-700 text-white",
  },
]

const FAQ: { q: string; a: string }[] = [
  {
    q: "How long does Bitcoin take?",
    a: "Usually 1–3 hours. A calendar commits submissions about once an hour, then 6 confirmations take about an hour more. Block times vary, so it can take longer; block time is accurate to about ±2 hours.",
  },
  {
    q: "What if a calendar never answers?",
    a: "Open the version and use “Submit again” or “Renew and submit”. Other calendars may already have accepted the version.",
  },
  {
    q: "Is there an instant timestamp?",
    a: "Yes — RFC 3161. A timestamp authority signs your version’s ID in seconds. The verifier must supply that authority’s root certificate for it to count.",
  },
  {
    q: "What is a witness?",
    a: "A co-signature from someone who saw this version. It adds a second signature, not independence — trust only witnesses you know personally.",
  },
  {
    q: "What is a partial export?",
    a: "Disclose only the files the verifier needs. The bundle still lists the total file count and messages, and says how many files were disclosed.",
  },
  {
    q: "Can I verify without unlocking?",
    a: "Yes. Verification needs no passphrase, changes nothing on this device, and works from the unlock screen.",
  },
  {
    q: "What if I lose my passphrase or device?",
    a: "Restore from an encrypted backup with your 24 words on a new device. Without the words, the identity cannot be recovered.",
  },
  {
    q: "How do I revoke a lost device?",
    a: "Security → Devices → Revoke, then send the revocation file to everyone who verifies for you. Revocation stops that device from signing new versions.",
  },
]

const SAFETY = [
  "Write the 24 words on paper. Never type them into a website, and never share them with a verifier.",
  "Keep an encrypted backup somewhere separate from this device.",
  "Give your fingerprint to the verifier in advance — it is what ties the proof to you.",
  "Lock the vault when you leave, and revoke any device you no longer control.",
]

function GuideContent({ onNavigate }: { onNavigate?: (screen: GuideTarget) => void }) {
  return (
    <div className="space-y-3.5">
      <PageHeader
        title="How it works"
        description="Everything ProofCore can do, in six short steps — plus what each verdict means and the answers people ask for most."
      />

      <Card>
        <CardHeader className="text-center">
          <CardTitle>Six steps from files to proof</CardTitle>
          <CardDescription>Follow them in order the first time; after that each step is one tap.</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-3">
          {STEPS.map((step, index) => (
            <div
              key={step.title}
              className="flex flex-col gap-1.5 rounded-xl bg-muted/40 p-3 ring-1 ring-border/60 transition-all duration-200 hover:-translate-y-0.5 hover:bg-muted/60 hover:ring-primary/20"
            >
              <div className="flex items-center gap-2">
                <span className="grid size-5 shrink-0 place-items-center rounded-full bg-gradient-to-br from-primary to-primary/75 text-[10px] font-semibold text-primary-foreground shadow-sm shadow-primary/30">
                  {index + 1}
                </span>
                <span className="grid size-7 shrink-0 place-items-center rounded-lg bg-gradient-to-br from-primary/15 to-primary/5 text-primary ring-1 ring-primary/15">
                  <step.icon className="size-3.5" />
                </span>
                <h3 className="text-[13px] font-semibold">{step.title}</h3>
              </div>
              <p className="text-[13px] leading-relaxed text-muted-foreground">{step.text}</p>
              {step.action && onNavigate && (
                <div className="pt-0.5">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => onNavigate(step.action!.target)}
                  >
                    {step.action.label}
                    <ArrowRightIcon />
                  </Button>
                </div>
              )}
            </div>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="text-center">
          <CardTitle>What the four verdicts mean</CardTitle>
          <CardDescription>Only a green “Verified” means every check passed.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {VERDICTS.map((verdict) => (
            <div
              key={verdict.code}
              className={cn("flex items-start gap-2.5 rounded-xl border p-3", verdict.row)}
            >
              <span
                className={cn(
                  "grid size-8 shrink-0 place-items-center rounded-lg shadow-sm",
                  verdict.iconWrap
                )}
              >
                <verdict.icon className="size-4" />
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-[15px] leading-none font-semibold tracking-tight">{verdict.title}</h3>
                  <Badge variant="outline" className="bg-background/60 font-mono text-[10px] tracking-wide">
                    {verdict.code}
                  </Badge>
                </div>
                <p className="mt-1 text-[13px] leading-relaxed">{verdict.text}</p>
              </div>
            </div>
          ))}
        </CardContent>
      </Card>

      <div className="grid gap-3 sm:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>What a proof says</CardTitle>
          </CardHeader>
          <CardContent className="space-y-1.5 text-[13px] leading-relaxed text-muted-foreground">
            <p>These exact files existed, unchanged, no later than the proven time.</p>
            <p>The record was signed by a device key certified by your identity.</p>
            <p>Anyone with the bundle and your fingerprint can check it independently.</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>What it does not say</CardTitle>
          </CardHeader>
          <CardContent className="space-y-1.5 text-[13px] leading-relaxed text-muted-foreground">
            <p>It is not authorship and not a creation date.</p>
            <p>Bitcoin block time is accurate to about ±2 hours.</p>
            <p>Exported files are not encrypted — anyone with the bundle can read them.</p>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="text-center">
          <CardTitle>Good to know</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-3">
          {FAQ.map((item) => (
            <div key={item.q} className="rounded-xl bg-muted/40 p-3 ring-1 ring-border/60 transition-colors hover:bg-muted/60 hover:ring-primary/15">
              <h3 className="text-[13px] font-semibold">{item.q}</h3>
              <p className="mt-0.5 text-[13px] leading-relaxed text-muted-foreground">{item.a}</p>
            </div>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2 text-primary">
            <TriangleAlertIcon className="size-4" />
            <CardTitle>Safety rules</CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          <ul className="space-y-2">
            {SAFETY.map((rule) => (
              <li key={rule} className="flex items-start gap-2 text-[13px] leading-relaxed">
                <LockKeyholeIcon className="mt-0.5 size-4 shrink-0 text-primary" />
                <span>{rule}</span>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>

      {onNavigate && (
        <Card className="bg-primary/5 ring-primary/15">
          <CardHeader className="text-center">
            <CardTitle>What do you want to do now?</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-wrap justify-center gap-2">
            <Button type="button" onClick={() => onNavigate("register")}>
              <FilePlus2Icon />
              Register files
            </Button>
            <Button type="button" variant="outline" onClick={() => onNavigate("projects")}>
              <FolderKanbanIcon />
              Export a bundle
            </Button>
            <Button type="button" variant="outline" onClick={() => onNavigate("verify")}>
              <ShieldCheckIcon />
              Verify a bundle
            </Button>
            <Button type="button" variant="outline" onClick={() => onNavigate("security")}>
              Security &amp; backup
            </Button>
          </CardContent>
        </Card>
      )}
    </div>
  )
}

export function GuideScreen({
  standalone = false,
  onBack,
  onNavigate,
}: {
  standalone?: boolean
  onBack?: () => void
  onNavigate?: (screen: GuideTarget) => void
}) {
  if (standalone) {
    return (
      <PublicShell width="max-w-7xl" onBack={onBack} backLabel="Back">
        <GuideContent />
      </PublicShell>
    )
  }
  return <GuideContent onNavigate={onNavigate} />
}
