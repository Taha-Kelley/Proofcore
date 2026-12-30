import { invoke } from "@tauri-apps/api/core"

export type NetworkStateName = "normal" | "offline" | "suspended" | "migrated"
export type Evidence = "local" | "pending" | "anchored"

export interface CmdError {
  code: string
  message: string
}

export interface Settings {
  explorers: string[]
  calendars: string[]
  tsa_url: string
}

export interface SyncStatus {
  running: boolean
  last_attempt_at: number | null
  last_checked_at: number | null
  last_error: string | null
  last_upgraded: number | null
  last_submitted: number | null
  sources_answered: number | null
}

export interface AppStatus {
  has_vault: boolean
  unlocked: boolean
  fingerprint: string | null
  device_id: string | null
  qr_svg: string | null
  network_state: NetworkStateName | null
  settings: Settings
  platform: string
  app_version: string
  idle_lock_secs: number
  vault_dir: string
  sync: SyncStatus
}

export interface UnlockedInfo {
  fingerprint: string
  device_id: string
  qr_svg: string
  network_state: NetworkStateName
}

export interface CreateResult extends UnlockedInfo {
  words: string
}

export interface VersionInfo {
  head: string
  parents: string[]
  message: string
  file_count: number
  device_time: number
  evidence: Evidence
}

export interface ProjectInfo {
  name: string
  id: string
  versions: VersionInfo[]
}

export interface RegisterResult {
  head: string
  project: string
  file_count: number
  submitted: number
  anchor_errors: string[]
}

export interface FileInfo {
  path: string
  size: number
}

export interface ProofInfo {
  anchor: string
  status: string
  block_height: number | null
}

export interface VersionDetail {
  project: string
  version: VersionInfo
  files: FileInfo[]
  proofs: ProofInfo[]
}

export interface ExportResult {
  location: string
  bytes: number
  file_count: number
  partial: boolean
}

export interface SavedFile {
  location: string
  bytes: number
  warnings?: string[]
}

export interface AddWitnessResult {
  identity: string
}

export interface RenewResult {
  id: string
  submitted: number
  anchor_errors: string[]
}

export interface ResubmitResult {
  submitted: number
  anchor_errors: string[]
}

export type Verdict = "VALID" | "PENDING" | "INVALID" | "UNVERIFIABLE"

export interface FileReport {
  path: string
  size: number
}

export interface WitnessReport {
  identity: string
  proven_time: number | null
}

export interface Report {
  verdict: Verdict
  proven_time: number | null
  time_source: string | null
  identity: string | null
  target: string | null
  message: string
  files: FileReport[]
  total_files: number
  witnesses: WitnessReport[]
  problems: string[]
  notes: string[]
}

export interface VerifyRequest {
  bundle: string
  fingerprint: string | null
  headerSource: "online" | "file" | "none"
  headersFile: string | null
  tsaRoots: string[]
  revocations: string[]
  extractTo: string | null
}

export interface VerifyOutcome {
  report: Report
  extracted_to: string | null
  header_source: string
}

export interface DeviceInfo {
  id: string
  created: number
  current: boolean
  revoked: boolean
}

export interface SyncResult {
  network_state: NetworkStateName
  sources_answered: number
  submitted: number
  anchor_errors: string[]
  upgraded: number
  checked_at: number
}

export interface SyncEvent {
  ok: boolean
  result: SyncResult | null
  error: CmdError | null
  status: SyncStatus
}

export interface Picked {
  location: string
  name: string
}

export function toCmdError(error: unknown): CmdError {
  if (error && typeof error === "object" && "message" in error) {
    const maybe = error as Partial<CmdError>
    return {
      code: typeof maybe.code === "string" ? maybe.code : "error",
      message: typeof maybe.message === "string" ? maybe.message : "Something went wrong.",
    }
  }
  if (typeof error === "string") return { code: "error", message: error }
  return { code: "error", message: "Something went wrong." }
}

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(command, args)
  } catch (error) {
    throw toCmdError(error)
  }
}

export const api = {
  getStatus: () => call<AppStatus>("get_status"),
  createVault: (passphrase: string) => call<CreateResult>("create_vault", { passphrase }),
  unlock: (passphrase: string) => call<UnlockedInfo>("unlock", { passphrase }),
  lock: () => call<boolean>("lock"),
  touchActivity: () => call<void>("touch_activity"),
  restoreBackup: (location: string, words: string, passphrase: string, replaceExisting: boolean) =>
    call<UnlockedInfo>("restore_backup", { location, words, passphrase, replaceExisting }),
  listProjects: () => call<ProjectInfo[]>("list_projects"),
  register: (project: string, message: string, files: string[], folders: string[]) =>
    call<RegisterResult>("register", { project, message, files, folders }),
  versionDetail: (head: string) => call<VersionDetail>("version_detail", { head }),
  exportBundle: (head: string, only: string[] | null, location: string) =>
    call<ExportResult>("export_bundle", { head, only, location }),
  addTimestamp: (head: string, url: string) => call<void>("add_timestamp", { head, url }),
  createWitness: (head: string, location: string) => call<SavedFile>("create_witness", { head, location }),
  addWitness: (location: string) => call<AddWitnessResult>("add_witness", { location }),
  renew: (head: string) => call<RenewResult>("renew", { head }),
  resubmit: (head: string) => call<ResubmitResult>("resubmit", { head }),
  verifyBundle: (request: VerifyRequest) => call<VerifyOutcome>("verify_bundle", { request }),
  syncNow: () => call<SyncResult>("sync_now"),
  updateSettings: (explorers: string[], calendars: string[], tsaUrl: string) =>
    call<Settings>("update_settings", { explorers, calendars, tsaUrl }),
  exportBackup: (location: string) => call<SavedFile>("export_backup", { location }),
  checkVault: (files: boolean) => call<string[]>("check_vault", { files }),
  listDevices: () => call<DeviceInfo[]>("list_devices"),
  revokeDevice: (words: string, certId: string, location: string) =>
    call<SavedFile>("revoke_device", { words, certId, location }),
  saveRevocationFile: (certId: string, location: string) =>
    call<SavedFile>("save_revocation_file", { certId, location }),
  pickFiles: () => call<Picked[]>("pick_files"),
  pickFolder: () => call<Picked | null>("pick_folder"),
  pickOpenFile: () => call<Picked | null>("pick_open_file"),
  pickSave: (suggestedName: string, mime: string | null) =>
    call<string | null>("pick_save", { suggestedName, mime }),
}
