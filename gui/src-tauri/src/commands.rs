use crate::error::CmdError;
use crate::locations;
use crate::settings::Settings;
use crate::state::{
    state_name, AppState, SyncEvent, SyncResult, SyncStatus, UnlockedInfo, IDLE_LOCK_SECS,
};
use proofcore::anchors::bitcoin::{Explorers, HeaderSource, TrustedHeaders};
use proofcore::anchors::{ots, tsa, Http, Proof};
use proofcore::network::NetworkState;
use proofcore::vault::{now, DeviceInfo, ProjectInfo, VersionInfo, Vault, MIN_PASSPHRASE};
use proofcore::verify::{verify, Policy, Report, Verdict};
use proofcore::{backup, Error};
use serde::{Deserialize, Serialize};
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::time::Duration;
use tauri::State;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Data returned to the frontend
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct AppStatus {
    pub has_vault: bool,
    pub unlocked: bool,
    pub fingerprint: Option<String>,
    pub device_id: Option<String>,
    pub qr_svg: Option<String>,
    pub network_state: Option<String>,
    pub settings: Settings,
    pub platform: String,
    pub app_version: String,
    pub idle_lock_secs: u64,
    pub vault_dir: String,
    pub sync: SyncStatus,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateResult {
    /// The 24 recovery words. Shown once; never stored, logged or sent anywhere.
    pub words: String,
    pub fingerprint: String,
    pub device_id: String,
    pub qr_svg: String,
    pub network_state: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegisterResult {
    pub head: String,
    pub project: String,
    pub file_count: usize,
    pub submitted: usize,
    pub anchor_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileInfo {
    pub path: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProofInfo {
    pub anchor: String,
    pub status: String,
    pub block_height: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct VersionDetail {
    pub project: String,
    pub version: VersionInfo,
    pub files: Vec<FileInfo>,
    pub proofs: Vec<ProofInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportResult {
    pub location: String,
    pub bytes: u64,
    pub file_count: u64,
    pub partial: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SavedFile {
    pub location: String,
    pub bytes: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddWitnessResult {
    pub identity: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RenewResult {
    pub id: String,
    pub submitted: usize,
    pub anchor_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResubmitResult {
    pub submitted: usize,
    pub anchor_errors: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct VerifyOutcome {
    pub report: Report,
    pub extracted_to: Option<String>,
    pub header_source: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyRequest {
    pub bundle: String,
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// "online" | "file" | "none"
    #[serde(default)]
    pub header_source: String,
    #[serde(default)]
    pub headers_file: Option<String>,
    #[serde(default)]
    pub tsa_roots: Vec<String>,
    #[serde(default)]
    pub revocations: Vec<String>,
    #[serde(default)]
    pub extract_to: Option<String>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// HTTP client with tighter timeouts than the CLI default, same limits (no redirects, 256 KiB).
struct GuiHttp(ureq::Agent);

impl Default for GuiHttp {
    fn default() -> Self {
        Self(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(12)))
                .timeout_connect(Some(Duration::from_secs(5)))
                .max_redirects(0)
                .build()
                .into(),
        )
    }
}

impl Http for GuiHttp {
    fn request(&self, url: &str, body: Option<(&str, &[u8])>) -> proofcore::Result<Vec<u8>> {
        let net = |e: ureq::Error| Error::Network(format!("{url}: {e}"));
        let mut res = match body {
            None => self.0.get(url).header("Accept", "application/vnd.opentimestamps.v1").call(),
            Some((ct, data)) => self.0.post(url).header("Content-Type", ct).send(data),
        }
        .map_err(net)?;
        if res.status().as_u16() != 200 {
            return Err(Error::Network(format!("{url}: HTTP {}", res.status())));
        }
        res.body_mut().with_config().limit(256 * 1024).read_to_vec().map_err(net)
    }
}

fn explorers_from(settings: &Settings) -> Explorers {
    Explorers { http: Box::new(GuiHttp::default()), urls: settings.explorers.clone() }
}

fn validate_new_passphrase(passphrase: &str) -> Result<(), CmdError> {
    if passphrase.chars().count() < MIN_PASSPHRASE {
        return Err(CmdError::input(format!(
            "The passphrase needs at least {MIN_PASSPHRASE} characters."
        )));
    }
    Ok(())
}

fn normalize_words(words: &str) -> Zeroizing<String> {
    Zeroizing::new(words.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn words_error(e: Error) -> CmdError {
    match &e {
        Error::Input(m) if m.contains("another identity") => {
            CmdError::new("words", "These recovery words belong to a different identity.")
        }
        Error::Input(m) if m.contains("recovery words") || m.contains("24 words") => {
            CmdError::new("words", "Those are not valid 24 recovery words. Check the spelling and the order.")
        }
        _ => e.into(),
    }
}

fn translate_restore_error(e: Error) -> CmdError {
    match &e {
        Error::Input(m) if m.contains("recovery words") || m.contains("24 words") => {
            CmdError::new("words", "Those are not valid 24 recovery words. Check the spelling and the order.")
        }
        Error::Crypto(m) if m.contains("recovery words") => {
            CmdError::new("words", "These recovery words do not belong to this backup.")
        }
        Error::Format(m) if m == "not a backup file" => {
            CmdError::new("format", "This is not a ProofCore backup file.")
        }
        Error::Io(io) => {
            let text = io.to_string();
            if text.contains("decryption failed") || text.contains("wrong key") {
                CmdError::new(
                    "words",
                    "These recovery words do not open this backup, or the backup file is damaged.",
                )
            } else if io.kind() == std::io::ErrorKind::UnexpectedEof {
                CmdError::new("format", "The backup file is damaged or incomplete.")
            } else {
                e.into()
            }
        }
        Error::Unlock => CmdError::new("unlock", "Wrong recovery words, or the backup is damaged."),
        _ => e.into(),
    }
}

fn parse_fingerprint(input: &str) -> Result<[u8; 32], CmdError> {
    let cleaned: String = input.chars().filter(|c| !matches!(c, ' ' | ':' | '-')).collect();
    let bytes = hex::decode(&cleaned)
        .map_err(|_| CmdError::input("A fingerprint is 64 hexadecimal characters (0-9, a-f)."))?;
    bytes
        .try_into()
        .map_err(|_| CmdError::input("A fingerprint must be exactly 64 hexadecimal characters (32 bytes)."))
}

fn parse_id(id: &str) -> Result<[u8; 32], CmdError> {
    let bytes = hex::decode(id.trim()).map_err(|_| CmdError::input("A version id is 64 hexadecimal characters."))?;
    bytes
        .try_into()
        .map_err(|_| CmdError::input("A version id is 64 hexadecimal characters."))
}

fn summarize_proof(p: &Proof) -> ProofInfo {
    match p.anchor.as_str() {
        "ots" => {
            let mut atts = Vec::new();
            if let Ok((digest, ts)) = ots::decode_file(&p.data) {
                if ts.walk(&digest, &mut atts).is_ok() {
                    if let Some(height) = atts.iter().find_map(|(_, a)| match a {
                        ots::Attestation::Bitcoin(h) => Some(*h),
                        _ => None,
                    }) {
                        return ProofInfo { anchor: "ots".into(), status: "bitcoin".into(), block_height: Some(height) };
                    }
                    if atts.iter().any(|(_, a)| matches!(a, ots::Attestation::Pending(_))) {
                        return ProofInfo { anchor: "ots".into(), status: "pending".into(), block_height: None };
                    }
                }
            }
            ProofInfo { anchor: "ots".into(), status: "unknown".into(), block_height: None }
        }
        "rfc3161" => ProofInfo { anchor: "rfc3161".into(), status: "timestamp".into(), block_height: None },
        other => ProofInfo { anchor: other.to_string(), status: "unknown".into(), block_height: None },
    }
}

// ---------------------------------------------------------------------------
// Command handlers (plain Rust, called by the Tauri wrappers below and by tests)
// ---------------------------------------------------------------------------

impl AppState {
    pub fn status(&self) -> AppStatus {
        let cached = self.cached_identity();
        AppStatus {
            has_vault: self.has_vault(),
            unlocked: self.is_unlocked(),
            fingerprint: cached.as_ref().map(|c| c.0.clone()),
            device_id: cached.as_ref().map(|c| c.1.clone()),
            qr_svg: cached.as_ref().map(|c| c.2.clone()),
            network_state: self.network_state_name().map(str::to_owned),
            settings: self.settings(),
            platform: std::env::consts::OS.to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            idle_lock_secs: IDLE_LOCK_SECS,
            vault_dir: self.vault_dir().display().to_string(),
            sync: self.sync_status(),
        }
    }

    pub fn create_vault(&self, passphrase: &str) -> Result<CreateResult, CmdError> {
        validate_new_passphrase(passphrase)?;
        if self.has_vault() {
            return Err(CmdError::new(
                "exists",
                "An identity already exists on this device. Unlock it instead.",
            ));
        }
        let pass = Zeroizing::new(passphrase.to_owned());
        let (vault, words) = Vault::create(self.vault_dir(), &pass)?;
        let info = self.set_vault(vault)?;
        Ok(CreateResult {
            words: words.to_string(),
            fingerprint: info.fingerprint,
            device_id: info.device_id,
            qr_svg: info.qr_svg,
            network_state: info.network_state,
        })
    }

    pub fn unlock(&self, passphrase: &str) -> Result<UnlockedInfo, CmdError> {
        if !self.has_vault() {
            return Err(CmdError::new(
                "no_vault",
                "There is no identity on this device yet. Create one first.",
            ));
        }
        if let Some((fingerprint, device_id, qr_svg)) = self.cached_identity() {
            self.touch();
            return Ok(UnlockedInfo {
                fingerprint,
                device_id,
                qr_svg,
                network_state: self.network_state_name().unwrap_or("normal").to_string(),
            });
        }
        let pass = Zeroizing::new(passphrase.to_owned());
        let vault = Vault::open(self.vault_dir(), &pass)?;
        self.set_vault(vault)
    }

    pub fn lock_now(&self) -> bool {
        self.lock()
    }

    pub fn touch_activity(&self) {
        self.touch();
    }

    pub fn restore_backup(
        &self,
        location: &str,
        words: &str,
        passphrase: &str,
        replace_existing: bool,
    ) -> Result<UnlockedInfo, CmdError> {
        validate_new_passphrase(passphrase)?;
        let words_clean = normalize_words(words);
        if words_clean.split(' ').count() != 24 {
            return Err(CmdError::new("words", "Enter all 24 recovery words, separated by spaces."));
        }
        if self.is_unlocked() {
            return Err(CmdError::input("Lock the vault before restoring from a backup."));
        }
        let mut moved_aside: Option<PathBuf> = None;
        if self.has_vault() {
            if !replace_existing {
                return Err(CmdError::new(
                    "exists",
                    "An identity already exists on this device. Unlock it, or choose to restore from backup instead.",
                ));
            }
            let stamp = now();
            let mut aside = self.data_dir().join(format!("vault.previous-{stamp}"));
            let mut n = 2;
            while aside.exists() {
                aside = self.data_dir().join(format!("vault.previous-{stamp}-{n}"));
                n += 1;
            }
            std::fs::rename(self.vault_dir(), &aside).map_err(|e| {
                CmdError::new("io", format!("Could not set the current vault aside: {e}"))
            })?;
            moved_aside = Some(aside);
        }
        let attempt = (|| -> Result<Vault, CmdError> {
            let mut reader = locations::open_seekable(self.app_handle(), location)?;
            let pass = Zeroizing::new(passphrase.to_owned());
            backup::restore(&mut reader, &words_clean, self.vault_dir(), &pass)
                .map_err(translate_restore_error)
        })();
        match attempt {
            Ok(vault) => self.set_vault(vault),
            Err(e) => {
                if let Some(aside) = moved_aside {
                    let _ = std::fs::rename(&aside, self.vault_dir());
                }
                Err(e)
            }
        }
    }

    pub fn list_projects(&self) -> Result<Vec<ProjectInfo>, CmdError> {
        let guard = self.lock_vault();
        let vault = guard.as_ref().ok_or_else(CmdError::locked)?;
        let projects = vault.projects()?;
        drop(guard);
        self.touch();
        Ok(projects)
    }

    pub fn register(
        &self,
        project: &str,
        message: &str,
        files: Vec<String>,
        folders: Vec<String>,
    ) -> Result<RegisterResult, CmdError> {
        let project_name = project.trim();
        if project_name.is_empty() {
            return Err(CmdError::input("Enter a project name."));
        }
        if files.is_empty() && folders.is_empty() {
            return Err(CmdError::input("Choose at least one file or folder."));
        }
        if self.is_unlocked() {
            let guard = self.lock_vault();
            if let Some(v) = guard.as_ref() {
                if v.network_state() == NetworkState::Suspended {
                    return Err(Error::Suspended.into());
                }
            }
        }
        let inputs = locations::collect_inputs(self.app_handle(), &files, &folders)?;
        let file_count = inputs.len();
        if file_count == 0 {
            return Err(CmdError::input("The selection contains no files."));
        }
        let settings = self.settings();
        let http = GuiHttp::default();
        let mut guard = self.lock_vault();
        let vault = guard.as_mut().ok_or_else(CmdError::locked)?;
        if vault.network_state() == NetworkState::Suspended {
            return Err(Error::Suspended.into());
        }
        let head = vault.register(project_name, inputs, message)?;
        let (submitted, anchor_errors) = match vault.anchor(&http, &settings.calendars, false) {
            Ok(results) => {
                let mine: Vec<_> = results.into_iter().filter(|r| r.id == head).collect();
                (
                    mine.iter().filter(|r| r.error.is_none()).count(),
                    mine.into_iter().filter_map(|r| r.error).collect(),
                )
            }
            Err(e) => (0, vec![CmdError::from(e).message]),
        };
        drop(guard);
        self.touch();
        Ok(RegisterResult {
            head,
            project: project_name.to_string(),
            file_count,
            submitted,
            anchor_errors,
        })
    }

    pub fn version_detail(&self, head: &str) -> Result<VersionDetail, CmdError> {
        let id = parse_id(head)?;
        let head = hex::encode(id);
        let (project, version, proofs, files) = {
            let guard = self.lock_vault();
            let vault = guard.as_ref().ok_or_else(CmdError::locked)?;
            let mut found: Option<(String, VersionInfo)> = None;
            for p in vault.projects()? {
                let ProjectInfo { name, versions, .. } = p;
                for v in versions {
                    if v.head == head {
                        found = Some((name, v));
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            let (project, version) = found
                .ok_or_else(|| CmdError::new("not_found", "This version is no longer in the vault."))?;
            // The vault keeps manifests private, so the file list comes from a full export
            // read back through the verifier in memory (no plaintext touches the disk).
            let mut buf = Cursor::new(Vec::new());
            vault.export(&head, None, &mut buf)?;
            let report = verify(Cursor::new(buf.into_inner()), &Policy::default(), None);
            if report.verdict == Verdict::Invalid {
                return Err(CmdError::new(
                    "format",
                    format!("Could not read this version's file list: {}", report.problems.join("; ")),
                ));
            }
            let files: Vec<FileInfo> = report
                .files
                .into_iter()
                .map(|f| FileInfo { path: f.path, size: f.size })
                .collect();
            let proofs: Vec<ProofInfo> = vault.proofs(&id)?.iter().map(summarize_proof).collect();
            (project, version, proofs, files)
        };
        self.touch();
        Ok(VersionDetail { project, version, files, proofs })
    }

    pub fn export_bundle(
        &self,
        head: &str,
        only: Option<Vec<String>>,
        location: &str,
    ) -> Result<ExportResult, CmdError> {
        let only = match only {
            Some(list) => {
                let cleaned: Vec<String> = list
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if cleaned.is_empty() {
                    return Err(CmdError::input("Select at least one file, or choose to export all files."));
                }
                Some(cleaned)
            }
            None => None,
        };
        let partial = only.is_some();
        let head_id = parse_id(head)?;
        let head = hex::encode(head_id);
        let (file_count, bytes) = {
            let guard = self.lock_vault();
            let vault = guard.as_ref().ok_or_else(CmdError::locked)?;
            let file_count = match &only {
                Some(list) => list.len() as u64,
                None => vault
                    .projects()?
                    .into_iter()
                    .flat_map(|p| p.versions)
                    .find(|v| v.head == head)
                    .map(|v| v.file_count)
                    .unwrap_or(0),
            };
            let ((), bytes) = locations::write_file(self.app_handle(), location, |f| {
                vault.export(&head, only.as_deref(), &mut *f)?;
                f.flush().map_err(locations::io_err)?;
                Ok(())
            })?;
            (file_count, bytes)
        };
        self.touch();
        Ok(ExportResult { location: location.trim().to_string(), bytes, file_count, partial })
    }

    pub fn add_timestamp(&self, head: &str, url: &str) -> Result<(), CmdError> {
        let url = url.trim();
        if url.is_empty() {
            return Err(CmdError::input("Enter the address of an RFC 3161 timestamp authority."));
        }
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(CmdError::input(
                "The timestamp authority address must start with https:// or http://.",
            ));
        }
        let http = GuiHttp::default();
        {
            let guard = self.lock_vault();
            let vault = guard.as_ref().ok_or_else(CmdError::locked)?;
            vault.add_tsa(&http, url, head)?;
        }
        let mut settings = self.settings();
        if settings.tsa_url != url {
            settings.tsa_url = url.to_string();
            let _ = self.save_settings(&settings);
        }
        self.touch();
        Ok(())
    }

    pub fn create_witness(&self, head: &str, location: &str) -> Result<SavedFile, CmdError> {
        let bytes = {
            let guard = self.lock_vault();
            let vault = guard.as_ref().ok_or_else(CmdError::locked)?;
            vault.witness(head)?
        };
        let written = locations::write_bytes(self.app_handle(), location, &bytes)?;
        self.touch();
        Ok(SavedFile { location: location.trim().to_string(), bytes: written, warnings: Vec::new() })
    }

    pub fn add_witness(&self, location: &str) -> Result<AddWitnessResult, CmdError> {
        let data = locations::read_bytes(self.app_handle(), location, 1024 * 1024)?;
        let identity = {
            let guard = self.lock_vault();
            let vault = guard.as_ref().ok_or_else(CmdError::locked)?;
            vault.add_witness(&data)?
        };
        self.touch();
        Ok(AddWitnessResult { identity })
    }

    pub fn renew(&self, head: &str) -> Result<RenewResult, CmdError> {
        let head_id = parse_id(head)?;
        let head = hex::encode(head_id);
        let settings = self.settings();
        let http = GuiHttp::default();
        let mut guard = self.lock_vault();
        let vault = guard.as_mut().ok_or_else(CmdError::locked)?;
        let id = vault.renew(&head)?;
        let (submitted, anchor_errors) = match vault.anchor(&http, &settings.calendars, false) {
            Ok(results) => {
                let mine: Vec<_> = results.into_iter().filter(|r| r.id == id).collect();
                (
                    mine.iter().filter(|r| r.error.is_none()).count(),
                    mine.into_iter().filter_map(|r| r.error).collect(),
                )
            }
            Err(e) => (0, vec![CmdError::from(e).message]),
        };
        drop(guard);
        self.touch();
        Ok(RenewResult { id, submitted, anchor_errors })
    }

    pub fn resubmit(&self, head: &str) -> Result<ResubmitResult, CmdError> {
        let head_id = parse_id(head)?;
        let head = hex::encode(head_id);
        let settings = self.settings();
        let http = GuiHttp::default();
        let mut guard = self.lock_vault();
        let vault = guard.as_mut().ok_or_else(CmdError::locked)?;
        let results = vault.anchor(&http, &settings.calendars, true)?;
        let mine: Vec<_> = results.into_iter().filter(|r| r.id == head).collect();
        let submitted = mine.iter().filter(|r| r.error.is_none()).count();
        let anchor_errors: Vec<String> = mine.into_iter().filter_map(|r| r.error).collect();
        drop(guard);
        self.touch();
        Ok(ResubmitResult { submitted, anchor_errors })
    }

    pub fn verify_bundle(&self, req: VerifyRequest) -> Result<VerifyOutcome, CmdError> {
        if req.bundle.trim().is_empty() {
            return Err(CmdError::input("Choose a bundle to verify."));
        }
        let settings = self.settings();
        let expected = match req.fingerprint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(parse_fingerprint(s)?),
            None => None,
        };
        let app = self.app_handle();

        enum Source {
            Online(Explorers),
            File(TrustedHeaders),
            None,
        }
        let header_kind = match req.header_source.trim() {
            "" => "online",
            other => other,
        };
        let source = match header_kind {
            "online" => {
                if settings.explorers.len() < 2 {
                    return Err(CmdError::input(
                        "At least two block explorers are required for online verification.",
                    ));
                }
                Source::Online(explorers_from(&settings))
            }
            "file" => {
                let loc = req
                    .headers_file
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| CmdError::input("Choose a headers file, or switch to online explorers."))?;
                let bytes = locations::read_bytes(app, loc, 64 * 1024 * 1024)?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| CmdError::input("The headers file is not valid UTF-8 text."))?;
                Source::File(TrustedHeaders::parse(&text)?)
            }
            "none" => Source::None,
            other => return Err(CmdError::input(format!("Unknown header source: {other}"))),
        };
        let header_ref: Option<&dyn HeaderSource> = match &source {
            Source::Online(e) => Some(e),
            Source::File(t) => Some(t),
            Source::None => None,
        };
        let mut policy = Policy { fingerprint: expected, headers: header_ref, ..Policy::default() };
        for loc in &req.tsa_roots {
            let bytes = locations::read_bytes(app, loc, 4 * 1024 * 1024)?;
            policy.tsa_roots.extend(tsa::load_roots(&bytes)?);
        }
        for loc in &req.revocations {
            let bytes = locations::read_bytes(app, loc, 4 * 1024 * 1024)?;
            policy.revocations.push(bytes);
        }
        let extract_path: Option<PathBuf> = match req.extract_to.as_deref().map(str::trim) {
            None => None,
            Some("") => {
                return Err(CmdError::input(
                    "Enter a folder for the extracted files, or turn extraction off.",
                ));
            }
            Some(raw) => Some(self.resolve_extract_path(raw)?),
        };
        let mut reader = locations::open_seekable(app, &req.bundle)?;
        let report = verify(&mut reader, &policy, extract_path.as_deref());
        let extracted_to = match (&extract_path, report.verdict) {
            (Some(_), Verdict::Invalid) => None,
            (Some(p), _) => Some(p.display().to_string()),
            (None, _) => None,
        };
        Ok(VerifyOutcome { report, extracted_to, header_source: header_kind.to_string() })
    }

    fn resolve_extract_path(&self, raw: &str) -> Result<PathBuf, CmdError> {
        if cfg!(target_os = "android") {
            let safe: String = raw
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ' | '.') { c } else { '_' })
                .collect();
            let trimmed = safe.trim().trim_matches('.').trim();
            let base: String = if trimmed.is_empty() { "verified-files".into() } else { trimmed.chars().take(80).collect() };
            let root = self.data_dir().join("verified");
            std::fs::create_dir_all(&root).map_err(locations::io_err)?;
            let mut candidate = root.join(&base);
            let mut n = 2;
            while candidate.exists() {
                candidate = root.join(format!("{base}-{n}"));
                n += 1;
            }
            Ok(candidate)
        } else {
            let path = PathBuf::from(raw);
            if path.exists() {
                return Err(CmdError::input(
                    "Choose a new folder that does not exist yet. Existing folders are never overwritten.",
                ));
            }
            if path.starts_with(self.vault_dir()) {
                return Err(CmdError::input("Choose a folder outside the vault folder."));
            }
            Ok(path)
        }
    }

    pub fn sync_now(&self) -> Result<SyncResult, CmdError> {
        if !self.is_unlocked() {
            return Err(CmdError::locked());
        }
        let started = now();
        self.mark_sync_started(started);
        let outcome = self.run_sync();
        if !self.is_unlocked() {
            // A lock was requested while the network work held the vault.
            self.lock();
        }
        let status = self.mark_sync_finished(&outcome);
        self.emit(
            "sync-finished",
            SyncEvent {
                ok: outcome.is_ok(),
                result: outcome.as_ref().ok().cloned(),
                error: outcome.as_ref().err().cloned(),
                status,
            },
        );
        outcome
    }

    fn run_sync(&self) -> Result<SyncResult, CmdError> {
        let settings = self.settings();
        let explorers = explorers_from(&settings);
        let times = explorers.newest_block_times();
        let http = GuiHttp::default();
        let mut guard = self.lock_vault();
        let vault = guard.as_mut().ok_or_else(CmdError::locked)?;
        let network_state = vault.update_network(&times, now())?;
        self.set_network_state(network_state);
        let (submitted, anchor_errors) = match vault.anchor(&http, &settings.calendars, false) {
            Ok(results) => (
                results.iter().filter(|r| r.error.is_none()).count(),
                results.into_iter().filter_map(|r| r.error).collect(),
            ),
            Err(e) => (0, vec![CmdError::from(e).message]),
        };
        let upgraded = vault.upgrade(&http, Some(&explorers), &[])?;
        Ok(SyncResult {
            network_state: state_name(network_state).to_string(),
            sources_answered: times.len(),
            submitted,
            anchor_errors,
            upgraded,
            checked_at: now(),
        })
    }

    pub fn update_settings(
        &self,
        explorers: Vec<String>,
        calendars: Vec<String>,
        tsa_url: String,
    ) -> Result<Settings, CmdError> {
        if !self.is_unlocked() {
            return Err(CmdError::locked());
        }
        let next = Settings { explorers, calendars, tsa_url }.validated()?;
        self.save_settings(&next)?;
        self.touch();
        Ok(next)
    }

    pub fn export_backup(&self, location: &str) -> Result<SavedFile, CmdError> {
        let (warnings, bytes) = {
            let guard = self.lock_vault();
            let vault = guard.as_ref().ok_or_else(CmdError::locked)?;
            locations::write_file(self.app_handle(), location, |f| {
                let warnings = backup::create(vault, &mut *f)?;
                f.flush().map_err(locations::io_err)?;
                Ok(warnings)
            })?
        };
        self.touch();
        Ok(SavedFile { location: location.trim().to_string(), bytes, warnings })
    }

    pub fn check_vault(&self, files: bool) -> Result<Vec<String>, CmdError> {
        let issues = {
            let guard = self.lock_vault();
            let vault = guard.as_ref().ok_or_else(CmdError::locked)?;
            vault.check(files)?
        };
        self.touch();
        Ok(issues)
    }

    pub fn list_devices(&self) -> Result<Vec<DeviceInfo>, CmdError> {
        let devices = {
            let guard = self.lock_vault();
            let vault = guard.as_ref().ok_or_else(CmdError::locked)?;
            vault.devices()?
        };
        self.touch();
        Ok(devices)
    }

    pub fn revoke_device(&self, words: &str, cert_id: &str, location: &str) -> Result<SavedFile, CmdError> {
        let words_clean = normalize_words(words);
        if words_clean.split(' ').count() != 24 {
            return Err(CmdError::new("words", "Enter all 24 recovery words, separated by spaces."));
        }
        let bytes = {
            let guard = self.lock_vault();
            let vault = guard.as_ref().ok_or_else(CmdError::locked)?;
            vault.revoke(&words_clean, cert_id).map_err(words_error)?
        };
        let written = locations::write_bytes(self.app_handle(), location, &bytes)?;
        self.touch();
        Ok(SavedFile { location: location.trim().to_string(), bytes: written, warnings: Vec::new() })
    }

    pub fn save_revocation_file(&self, cert_id: &str, location: &str) -> Result<SavedFile, CmdError> {
        let cert = parse_id(cert_id)?;
        let files = {
            let guard = self.lock_vault();
            let vault = guard.as_ref().ok_or_else(CmdError::locked)?;
            vault.revocation_files()?
        };
        let mut found = None;
        for file in files {
            if let Ok((signed, _)) = proofcore::verify::decode_revocation_file(&file) {
                if let Ok(rev) = proofcore::model::Revocation::open(&signed) {
                    if rev.cert_id == cert {
                        found = Some(file);
                        break;
                    }
                }
            }
        }
        let bytes = found.ok_or_else(|| {
            CmdError::new("not_found", "No revocation file exists for this device.")
        })?;
        let written = locations::write_bytes(self.app_handle(), location, &bytes)?;
        self.touch();
        Ok(SavedFile { location: location.trim().to_string(), bytes: written, warnings: Vec::new() })
    }
}

// ---------------------------------------------------------------------------
// Tauri command wrappers
// ---------------------------------------------------------------------------

fn join_err(e: tauri::Error) -> CmdError {
    CmdError::internal(format!("The background task could not finish: {e}"))
}

macro_rules! blocking {
    ($state:expr, $body:expr) => {{
        let st: AppState = $state.inner().clone();
        tauri::async_runtime::spawn_blocking(move || $body(&st))
            .await
            .map_err(join_err)?
    }};
}

#[tauri::command]
pub async fn get_status(state: State<'_, AppState>) -> Result<AppStatus, CmdError> {
    blocking!(state, |st: &AppState| Ok(st.status()))
}

#[tauri::command]
pub async fn create_vault(state: State<'_, AppState>, passphrase: String) -> Result<CreateResult, CmdError> {
    let st: AppState = state.inner().clone();
    let result = {
        let st2 = st.clone();
        tauri::async_runtime::spawn_blocking(move || st2.create_vault(&passphrase))
            .await
            .map_err(join_err)?
    }?;
    st.spawn_sync();
    Ok(result)
}

#[tauri::command]
pub async fn unlock(state: State<'_, AppState>, passphrase: String) -> Result<UnlockedInfo, CmdError> {
    let st: AppState = state.inner().clone();
    let result = {
        let st2 = st.clone();
        tauri::async_runtime::spawn_blocking(move || st2.unlock(&passphrase))
            .await
            .map_err(join_err)?
    }?;
    st.spawn_sync();
    Ok(result)
}

#[tauri::command]
pub async fn lock(state: State<'_, AppState>) -> Result<bool, CmdError> {
    let st: AppState = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || Ok(st.lock_now()))
        .await
        .map_err(join_err)?
}

#[tauri::command]
pub fn touch_activity(state: State<'_, AppState>) {
    state.touch_activity();
}

#[tauri::command]
pub async fn restore_backup(
    state: State<'_, AppState>,
    location: String,
    words: String,
    passphrase: String,
    replace_existing: bool,
) -> Result<UnlockedInfo, CmdError> {
    let st: AppState = state.inner().clone();
    let words = Zeroizing::new(words);
    let passphrase = Zeroizing::new(passphrase);
    let result = {
        let st2 = st.clone();
        tauri::async_runtime::spawn_blocking(move || {
            st2.restore_backup(&location, &words, &passphrase, replace_existing)
        })
        .await
        .map_err(join_err)?
    }?;
    st.spawn_sync();
    Ok(result)
}

#[tauri::command]
pub async fn list_projects(state: State<'_, AppState>) -> Result<Vec<ProjectInfo>, CmdError> {
    blocking!(state, |st: &AppState| st.list_projects())
}

#[tauri::command]
pub async fn register(
    state: State<'_, AppState>,
    project: String,
    message: String,
    files: Vec<String>,
    folders: Vec<String>,
) -> Result<RegisterResult, CmdError> {
    let st: AppState = state.inner().clone();
    let result = {
        let st2 = st.clone();
        tauri::async_runtime::spawn_blocking(move || st2.register(&project, &message, files, folders))
            .await
            .map_err(join_err)?
    }?;
    st.spawn_sync();
    Ok(result)
}

#[tauri::command]
pub async fn version_detail(state: State<'_, AppState>, head: String) -> Result<VersionDetail, CmdError> {
    blocking!(state, |st: &AppState| st.version_detail(&head))
}

#[tauri::command]
pub async fn export_bundle(
    state: State<'_, AppState>,
    head: String,
    only: Option<Vec<String>>,
    location: String,
) -> Result<ExportResult, CmdError> {
    blocking!(state, |st: &AppState| st.export_bundle(&head, only, &location))
}

#[tauri::command]
pub async fn add_timestamp(state: State<'_, AppState>, head: String, url: String) -> Result<(), CmdError> {
    blocking!(state, |st: &AppState| st.add_timestamp(&head, &url))
}

#[tauri::command]
pub async fn create_witness(
    state: State<'_, AppState>,
    head: String,
    location: String,
) -> Result<SavedFile, CmdError> {
    blocking!(state, |st: &AppState| st.create_witness(&head, &location))
}

#[tauri::command]
pub async fn add_witness(state: State<'_, AppState>, location: String) -> Result<AddWitnessResult, CmdError> {
    blocking!(state, |st: &AppState| st.add_witness(&location))
}

#[tauri::command]
pub async fn renew(state: State<'_, AppState>, head: String) -> Result<RenewResult, CmdError> {
    let st: AppState = state.inner().clone();
    let result = {
        let st2 = st.clone();
        tauri::async_runtime::spawn_blocking(move || st2.renew(&head))
            .await
            .map_err(join_err)?
    }?;
    st.spawn_sync();
    Ok(result)
}

#[tauri::command]
pub async fn resubmit(state: State<'_, AppState>, head: String) -> Result<ResubmitResult, CmdError> {
    let st: AppState = state.inner().clone();
    let result = {
        let st2 = st.clone();
        tauri::async_runtime::spawn_blocking(move || st2.resubmit(&head))
            .await
            .map_err(join_err)?
    }?;
    st.spawn_sync();
    Ok(result)
}

#[tauri::command]
pub async fn verify_bundle(state: State<'_, AppState>, request: VerifyRequest) -> Result<VerifyOutcome, CmdError> {
    blocking!(state, |st: &AppState| st.verify_bundle(request))
}

#[tauri::command]
pub async fn sync_now(state: State<'_, AppState>) -> Result<SyncResult, CmdError> {
    blocking!(state, |st: &AppState| st.sync_now())
}

#[tauri::command]
pub async fn update_settings(
    state: State<'_, AppState>,
    explorers: Vec<String>,
    calendars: Vec<String>,
    tsa_url: String,
) -> Result<Settings, CmdError> {
    blocking!(state, |st: &AppState| st.update_settings(explorers, calendars, tsa_url))
}

#[tauri::command]
pub async fn export_backup(state: State<'_, AppState>, location: String) -> Result<SavedFile, CmdError> {
    blocking!(state, |st: &AppState| st.export_backup(&location))
}

#[tauri::command]
pub async fn check_vault(state: State<'_, AppState>, files: bool) -> Result<Vec<String>, CmdError> {
    blocking!(state, |st: &AppState| st.check_vault(files))
}

#[tauri::command]
pub async fn list_devices(state: State<'_, AppState>) -> Result<Vec<DeviceInfo>, CmdError> {
    blocking!(state, |st: &AppState| st.list_devices())
}

#[tauri::command]
pub async fn revoke_device(
    state: State<'_, AppState>,
    words: String,
    cert_id: String,
    location: String,
) -> Result<SavedFile, CmdError> {
    let words = Zeroizing::new(words);
    blocking!(state, |st: &AppState| st.revoke_device(&words, &cert_id, &location))
}

#[tauri::command]
pub async fn save_revocation_file(
    state: State<'_, AppState>,
    cert_id: String,
    location: String,
) -> Result<SavedFile, CmdError> {
    blocking!(state, |st: &AppState| st.save_revocation_file(&cert_id, &location))
}

// Android pickers (the desktop uses the dialog plugin from the frontend).

#[tauri::command]
pub async fn pick_files<R: tauri::Runtime>(app: tauri::AppHandle<R>) -> Result<Vec<locations::Picked>, CmdError> {
    locations::pick_files_android(&app).await
}

#[tauri::command]
pub async fn pick_folder<R: tauri::Runtime>(app: tauri::AppHandle<R>) -> Result<Option<locations::Picked>, CmdError> {
    locations::pick_folder_android(&app).await
}

#[tauri::command]
pub async fn pick_open_file<R: tauri::Runtime>(app: tauri::AppHandle<R>) -> Result<Option<locations::Picked>, CmdError> {
    locations::pick_open_file_android(&app).await
}

#[tauri::command]
pub async fn pick_save<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    suggested_name: String,
    mime: Option<String>,
) -> Result<Option<String>, CmdError> {
    locations::pick_save_android(&app, &suggested_name, mime.as_deref()).await
}
