use crate::error::CmdError;
use proofcore::anchors::bitcoin::DEFAULT_EXPLORERS;
use proofcore::anchors::ots;
use serde::{Deserialize, Serialize};

pub const MAX_ADDRESSES: usize = 16;

/// Non-secret preferences. Stored next to the vault folder, never inside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Block explorer API bases (Esplora style). At least two are required.
    pub explorers: Vec<String>,
    /// OpenTimestamps calendars.
    pub calendars: Vec<String>,
    /// Last RFC 3161 authority address typed by the user (empty until used).
    #[serde(default)]
    pub tsa_url: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            explorers: DEFAULT_EXPLORERS.iter().map(|s| s.to_string()).collect(),
            calendars: ots::DEFAULT_CALENDARS.iter().map(|s| s.to_string()).collect(),
            tsa_url: String::new(),
        }
    }
}

/// HTTPS everywhere; plain HTTP only for a node on this machine, matching the core.
pub fn valid_address(address: &str) -> bool {
    let a = address.trim();
    if a.is_empty() || a.len() > 500 || a.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    a.starts_with("https://") || a.starts_with("http://127.0.0.1:") || a.starts_with("http://localhost:")
}

fn clean_list(items: Vec<String>, what: &str) -> Result<Vec<String>, CmdError> {
    let mut out: Vec<String> = Vec::new();
    for raw in items {
        let item = raw.trim().trim_end_matches('/').to_string();
        if item.is_empty() {
            continue;
        }
        if !valid_address(&item) {
            return Err(CmdError::input(format!(
                "{what} address must start with https:// (plain http is only allowed for localhost): {item}"
            )));
        }
        if !out.contains(&item) {
            out.push(item);
        }
    }
    if out.len() > MAX_ADDRESSES {
        return Err(CmdError::input(format!("Use at most {MAX_ADDRESSES} {what} addresses.")));
    }
    Ok(out)
}

impl Settings {
    /// Strict validation used when the user saves settings.
    pub fn validated(self) -> Result<Self, CmdError> {
        let explorers = clean_list(self.explorers, "Explorer")?;
        let calendars = clean_list(self.calendars, "Calendar")?;
        if explorers.len() < 2 {
            return Err(CmdError::input("At least two block explorers are required."));
        }
        if calendars.is_empty() {
            return Err(CmdError::input("At least one OpenTimestamps calendar is required."));
        }
        let tsa_url = self.tsa_url.trim().to_string();
        if !tsa_url.is_empty() && !valid_address(&tsa_url) {
            return Err(CmdError::input(
                "The timestamp authority address must start with https:// (plain http is only allowed for localhost).",
            ));
        }
        Ok(Self { explorers, calendars, tsa_url })
    }

    /// Lenient repair used when loading from disk: security-relevant minimums are never lowered.
    pub fn repaired(self) -> Self {
        let defaults = Self::default();
        let explorers = clean_list(self.explorers, "Explorer")
            .ok()
            .filter(|v| v.len() >= 2)
            .unwrap_or(defaults.explorers);
        let calendars = clean_list(self.calendars, "Calendar")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or(defaults.calendars);
        let tsa_url = if self.tsa_url.trim().is_empty() || !valid_address(&self.tsa_url) {
            String::new()
        } else {
            self.tsa_url.trim().to_string()
        };
        Self { explorers, calendars, tsa_url }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let s = Settings::default().validated().unwrap();
        assert!(s.explorers.len() >= 2);
        assert!(!s.calendars.is_empty());
    }

    #[test]
    fn one_explorer_is_refused() {
        let mut s = Settings::default();
        s.explorers = vec!["https://blockstream.info/api".into()];
        assert!(s.validated().is_err());
    }

    #[test]
    fn plain_http_is_only_for_localhost() {
        let mut s = Settings::default();
        s.explorers = vec!["http://example.com".into(), "https://blockstream.info/api".into()];
        assert!(s.clone().validated().is_err());
        s.explorers = vec!["http://127.0.0.1:3000".into(), "https://blockstream.info/api".into()];
        assert!(s.validated().is_ok());
    }

    #[test]
    fn repair_never_lowers_explorers() {
        let broken = Settings { explorers: vec!["https://one.example".into()], calendars: vec![], tsa_url: "nope".into() };
        let fixed = broken.repaired();
        assert!(fixed.explorers.len() >= 2);
        assert!(!fixed.calendars.is_empty());
        assert!(fixed.tsa_url.is_empty());
    }
}
