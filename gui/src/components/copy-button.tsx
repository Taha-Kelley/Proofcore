import { useState } from "react"
import { CheckIcon, CopyIcon } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"

function useCopy(value: string) {
  const [copied, setCopied] = useState(false)
  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1600)
    } catch {
      // Clipboard access can be denied by the OS; the value stays selectable.
    }
  }
  return { copied, copy }
}

export function CopyButton({
  value,
  label = "Copy",
  className,
}: {
  value: string
  label?: string
  className?: string
}) {
  const { copied, copy } = useCopy(value)
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            onClick={copy}
            className={className}
            aria-label={copied ? "Copied" : label}
          />
        }
      >
        {copied ? <CheckIcon className="text-primary" /> : <CopyIcon />}
      </TooltipTrigger>
      <TooltipContent>{copied ? "Copied" : label}</TooltipContent>
    </Tooltip>
  )
}

export function CopyTextButton({
  value,
  label = "Copy",
  className,
}: {
  value: string
  label?: string
  className?: string
}) {
  const { copied, copy } = useCopy(value)
  return (
    <Button type="button" variant="outline" size="sm" onClick={copy} className={className}>
      {copied ? <CheckIcon className="text-primary" /> : <CopyIcon />}
      {copied ? "Copied" : label}
    </Button>
  )
}
