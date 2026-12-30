export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—"
  if (bytes < 1024) return `${bytes} B`
  const units = ["KB", "MB", "GB", "TB"]
  let value = bytes / 1024
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  const digits = value >= 100 ? 0 : value >= 10 ? 1 : 2
  return `${value.toFixed(digits)} ${units[unit]}`
}

const LOCAL_FORMAT = new Intl.DateTimeFormat("en-US", {
  dateStyle: "medium",
  timeStyle: "short",
  calendar: "gregory",
  numberingSystem: "latn",
})

const UTC_FORMAT = new Intl.DateTimeFormat("en-US", {
  year: "numeric",
  month: "short",
  day: "numeric",
  hour: "numeric",
  minute: "2-digit",
  timeZone: "UTC",
  timeZoneName: "short",
  calendar: "gregory",
  numberingSystem: "latn",
})

export function formatLocal(unixSeconds: number | null | undefined): string {
  if (!unixSeconds) return "—"
  return LOCAL_FORMAT.format(new Date(unixSeconds * 1000))
}

export function formatUtc(unixSeconds: number | null | undefined): string {
  if (!unixSeconds) return "—"
  return UTC_FORMAT.format(new Date(unixSeconds * 1000))
}

export function shortId(id: string, head = 10, tail = 6): string {
  if (id.length <= head + tail + 1) return id
  return `${id.slice(0, head)}…${id.slice(-tail)}`
}

export function utf8Length(text: string): number {
  return new TextEncoder().encode(text).length
}

export function normalizeHexInput(input: string): string {
  return input.replace(/[\s:-]/g, "").toLowerCase()
}

export function isHex64(input: string): boolean {
  return /^[0-9a-f]{64}$/.test(normalizeHexInput(input))
}

export function basename(path: string): string {
  const clean = path.replace(/[\\/]+$/, "")
  const parts = clean.split(/[\\/]/)
  return parts[parts.length - 1] || clean
}

export function joinPath(parent: string, child: string): string {
  const sep = parent.includes("\\") ? "\\" : "/"
  return parent.replace(/[\\/]+$/, "") + sep + child
}

export function parentDir(path: string): string {
  const clean = path.replace(/[\\/]+$/, "")
  const idx = Math.max(clean.lastIndexOf("/"), clean.lastIndexOf("\\"))
  return idx > 0 ? clean.slice(0, idx) : ""
}

export function suggestFolderName(bundleName: string): string {
  const stem = bundleName.replace(/\.zip$/i, "").replace(/[^\w.-]+/g, "-").replace(/^-+|-+$/g, "") || "bundle"
  return `${stem}-files`
}
