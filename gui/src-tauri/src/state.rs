use crate::error::CmdError;
use crate::qr;
use crate::settings::Settings;
use proofcore::network::NetworkState;
use proofcore::vault::{now, Vault};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError};
use tauri::{AppHandle, Emitter};

/// Lock the vault after this many seconds without user activity.
pub const IDLE_LOCK_SECS: u64 = 5 * 60;
/// Automatic network check interval.
pub const SYNC_INTERVAL_SECS: u64 = 60 * 60;

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct SyncStatus {
    pub running: bool,
    pub last_attempt_at: Option<u64>,
    pub last_checked_at: Option<u64>,
    pub last_error: Option<String>,
    pub last_upgraded: Option<usize>,
    pub last_submitted: Option<usize>,
    pub sources_answered: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncResult {
    /// "normal" | "offline" | "suspended" | "migrated"
    pub network_state: String,
    pub sources_answered: usize,
    pub submitted: usize,
    pub anchor_errors: Vec<String>,
    pub upgraded: usize,
    pub checked_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncEvent {
    pub ok: bool,
    pub result: Option<SyncResult>,
    pub error: Option<CmdError>,
    pub status: SyncStatus,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnlockedInfo {
    pub fingerprint: String,
    pub device_id: String,
    pub qr_svg: String,
    pub network_state: String,
}

struct CachedIdentity {
    fingerprint: String,
    device_id: String,
    qr_svg: String,
}

fn network_code(state: NetworkState) -> u8 {
    match state {
        NetworkState::Normal => 1,
        NetworkState::Offline => 2,
        NetworkState::Suspended => 3,
        NetworkState::Migrated => 4,
    }
}

pub fn network_name(code: u8) -> Option<&'static str> {
    match code {
        1 => Some("normal"),
        2 => Some("offline"),
        3 => Some("suspended"),
        4 => Some("migrated"),
        _ => None,
    }
}

pub fn state_name(state: NetworkState) -> &'static str {
    network_name(network_code(state)).unwrap_or("normal")
}

struct Inner {
    data_dir: PathBuf,
    vault_dir: PathBuf,
    settings_path: PathBuf,
    vault: Mutex<Option<Vault>>,
    unlocked: AtomicBool,
    lock_requested: AtomicBool,
    identity: Mutex<Option<CachedIdentity>>,
    network_code: AtomicU8,
    settings: Mutex<Settings>,
    last_activity: AtomicU64,
    sync: Mutex<SyncStatus>,
    syncing: AtomicBool,
    app_handle: OnceLock<AppHandle>,
}

/// Shared application state managed by Tauri and passed to every command.
#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

impl AppState {
    pub fn new(data_dir: PathBuf) -> Self {
        let vault_dir = data_dir.join("vault");
        let settings_path = data_dir.join("settings.json");
        let settings = load_settings(&settings_path);
        Self {
            inner: Arc::new(Inner {
                data_dir,
                vault_dir,
                settings_path,
                vault: Mutex::new(None),
                unlocked: AtomicBool::new(false),
                lock_requested: AtomicBool::new(false),
                identity: Mutex::new(None),
                network_code: AtomicU8::new(0),
                settings: Mutex::new(settings),
                last_activity: AtomicU64::new(0),
                sync: Mutex::new(SyncStatus::default()),
                syncing: AtomicBool::new(false),
                app_handle: OnceLock::new(),
            }),
        }
    }

    pub fn attach_app(&self, handle: AppHandle) {
        let _ = self.inner.app_handle.set(handle);
    }

    pub fn app_handle(&self) -> Option<&AppHandle> {
        self.inner.app_handle.get()
    }

    pub fn data_dir(&self) -> &Path {
        &self.inner.data_dir
    }

    pub fn vault_dir(&self) -> &Path {
        &self.inner.vault_dir
    }

    pub fn has_vault(&self) -> bool {
        self.inner.vault_dir.join("vault.cbor").is_file()
    }

    /// Lock-free check used by status polling and the idle timer.
    pub fn is_unlocked(&self) -> bool {
        self.inner.unlocked.load(Ordering::SeqCst)
    }

    pub(crate) fn lock_vault(&self) -> MutexGuard<'_, Option<Vault>> {
        let mut guard = self.inner.vault.lock().unwrap_or_else(|e| e.into_inner());
        if self.inner.lock_requested.swap(false, Ordering::SeqCst) {
            guard.take();
        }
        guard
    }

    /// Store an opened vault and cache its public identity for status calls.
    pub(crate) fn set_vault(&self, vault: Vault) -> Result<UnlockedInfo, CmdError> {
        let fingerprint = vault.fingerprint();
        let device_id = vault.device_cert_id()?;
        let qr_svg = qr::fingerprint_svg(&fingerprint)?;
        let network_state = state_name(vault.network_state()).to_string();
        *self.inner.identity.lock().unwrap_or_else(|e| e.into_inner()) = Some(CachedIdentity {
            fingerprint: fingerprint.clone(),
            device_id: device_id.clone(),
            qr_svg: qr_svg.clone(),
        });
        self.inner.network_code.store(network_code(vault.network_state()), Ordering::SeqCst);
        self.inner.lock_requested.store(false, Ordering::SeqCst);
        {
            let mut guard = self.inner.vault.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(vault);
        }
        self.inner.unlocked.store(true, Ordering::SeqCst);
        self.touch();
        Ok(UnlockedInfo { fingerprint, device_id, qr_svg, network_state })
    }

    pub(crate) fn cached_identity(&self) -> Option<(String, String, String)> {
        self.inner
            .identity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|c| (c.fingerprint.clone(), c.device_id.clone(), c.qr_svg.clone()))
    }

    pub fn network_state_name(&self) -> Option<&'static str> {
        network_name(self.inner.network_code.load(Ordering::SeqCst))
    }

    pub fn set_network_state(&self, state: NetworkState) {
        self.inner.network_code.store(network_code(state), Ordering::SeqCst);
    }

    pub fn settings(&self) -> Settings {
        self.inner.settings.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn save_settings(&self, next: &Settings) -> Result<(), CmdError> {
        *self.inner.settings.lock().unwrap_or_else(|e| e.into_inner()) = next.clone();
        std::fs::create_dir_all(&self.inner.data_dir)
            .map_err(|e| CmdError::new("io", format!("Could not save settings: {e}")))?;
        let json = serde_json::to_vec_pretty(next).map_err(|e| CmdError::internal(format!("Settings: {e}")))?;
        let tmp = self.inner.settings_path.with_extension("json.tmp");
        std::fs::write(&tmp, &json).map_err(|e| CmdError::new("io", format!("Could not save settings: {e}")))?;
        std::fs::rename(&tmp, &self.inner.settings_path)
            .map_err(|e| CmdError::new("io", format!("Could not save settings: {e}")))?;
        Ok(())
    }

    /// Record user activity so the idle lock does not fire.
    pub fn touch(&self) {
        self.inner.last_activity.store(now(), Ordering::SeqCst);
    }

    pub fn touch_at(&self, at: u64) {
        self.inner.last_activity.store(at, Ordering::SeqCst);
    }

    pub fn last_activity(&self) -> u64 {
        self.inner.last_activity.load(Ordering::SeqCst)
    }

    fn clear_identity(&self) {
        *self.inner.identity.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.inner.network_code.store(0, Ordering::SeqCst);
    }

    /// Drop the open vault. Returns true if a vault was open (or about to be).
    pub fn lock(&self) -> bool {
        self.inner.lock_requested.store(false, Ordering::SeqCst);
        let was_unlocked = self.inner.unlocked.swap(false, Ordering::SeqCst);
        self.clear_identity();
        match self.inner.vault.try_lock() {
            Ok(mut guard) => {
                let had = guard.take().is_some();
                was_unlocked || had
            }
            Err(TryLockError::WouldBlock) => {
                // A network operation is holding the vault; drop it as soon as it finishes.
                self.inner.lock_requested.store(true, Ordering::SeqCst);
                was_unlocked
            }
            Err(TryLockError::Poisoned(p)) => {
                let mut guard = p.into_inner();
                let had = guard.take().is_some();
                was_unlocked || had
            }
        }
    }

    /// Lock only when the vault has been idle for `IDLE_LOCK_SECS` (or a lock is pending).
    pub fn lock_if_idle(&self, at: u64) -> bool {
        if !self.is_unlocked() {
            if self.inner.lock_requested.load(Ordering::SeqCst) {
                return self.lock();
            }
            return false;
        }
        if at.saturating_sub(self.last_activity()) < IDLE_LOCK_SECS {
            return false;
        }
        self.lock()
    }

    pub fn sync_status(&self) -> SyncStatus {
        self.inner.sync.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn update_sync(&self, f: impl FnOnce(&mut SyncStatus)) -> SyncStatus {
        let mut guard = self.inner.sync.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard);
        guard.clone()
    }

    pub fn mark_sync_started(&self, at: u64) -> SyncStatus {
        self.update_sync(|s| {
            s.running = true;
            s.last_attempt_at = Some(at);
        })
    }

    pub fn mark_sync_finished(&self, result: &Result<SyncResult, CmdError>) -> SyncStatus {
        self.update_sync(|s| {
            s.running = false;
            match result {
                Ok(r) => {
                    s.last_checked_at = Some(r.checked_at);
                    s.last_error = None;
                    s.last_upgraded = Some(r.upgraded);
                    s.last_submitted = Some(r.submitted);
                    s.sources_answered = Some(r.sources_answered);
                }
                Err(e) => {
                    s.last_error = Some(e.message.clone());
                }
            }
        })
    }

    pub fn sync_due(&self, at: u64) -> bool {
        let status = self.sync_status();
        !status.running && status.last_attempt_at.is_none_or(|t| at.saturating_sub(t) >= SYNC_INTERVAL_SECS)
    }

    pub fn emit<S: Serialize + Clone>(&self, event: &str, payload: S) {
        if let Some(app) = self.app_handle() {
            let _ = app.emit(event, payload);
        }
    }

    /// Run the network check in the background (used after unlock and hourly).
    /// Does nothing when the vault is locked or a check is already running.
    pub fn spawn_sync(&self) {
        if !self.is_unlocked() {
            return;
        }
        if self.inner.syncing.swap(true, Ordering::SeqCst) {
            return;
        }
        let state = self.clone();
        tauri::async_runtime::spawn(async move {
            let worker = state.clone();
            let joined = tauri::async_runtime::spawn_blocking(move || worker.sync_now()).await;
            state.inner.syncing.store(false, Ordering::SeqCst);
            if let Err(e) = joined {
                let err = CmdError::internal(format!("The network check could not finish: {e}"));
                let status = state.mark_sync_finished(&Err(err.clone()));
                state.emit(
                    "sync-finished",
                    SyncEvent { ok: false, result: None, error: Some(err), status },
                );
            }
        });
    }
}

fn load_settings(path: &Path) -> Settings {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<Settings>(&bytes)
            .map(Settings::repaired)
            .unwrap_or_default(),
        Err(_) => Settings::default(),
    }
}
