import { open, save } from "@tauri-apps/plugin-dialog"
import { api, type Picked } from "@/lib/api"
import { basename } from "@/lib/format"

export interface DialogFilter {
  name: string
  extensions: string[]
}

function fromPath(location: string): Picked {
  return { location, name: basename(location) }
}

export async function pickFiles(platform: string): Promise<Picked[]> {
  if (platform === "android") return api.pickFiles()
  const selected = await open({ multiple: true, directory: false, title: "Choose files" })
  if (!selected) return []
  const list = Array.isArray(selected) ? selected : [selected]
  return list.map(fromPath)
}

export async function pickFolder(platform: string): Promise<Picked | null> {
  if (platform === "android") return api.pickFolder()
  const selected = await open({ multiple: false, directory: true, title: "Choose a folder" })
  if (!selected || Array.isArray(selected)) return null
  return fromPath(selected)
}

export async function pickOpenFile(
  platform: string,
  options: { title?: string; filters?: DialogFilter[] } = {}
): Promise<Picked | null> {
  if (platform === "android") return api.pickOpenFile()
  const selected = await open({
    multiple: false,
    directory: false,
    title: options.title,
    filters: options.filters,
  })
  if (!selected || Array.isArray(selected)) return null
  return fromPath(selected)
}

export async function pickSave(
  platform: string,
  options: {
    title?: string
    suggestedName: string
    filters?: DialogFilter[]
    mime?: string
  }
): Promise<string | null> {
  if (platform === "android") {
    return api.pickSave(options.suggestedName, options.mime ?? null)
  }
  const selected = await save({
    title: options.title,
    defaultPath: options.suggestedName,
    filters: options.filters,
  })
  return selected ?? null
}
