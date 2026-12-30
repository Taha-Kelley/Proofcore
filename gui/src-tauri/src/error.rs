use serde::{Deserialize, Serialize};

/// Error returned to the frontend by every command.
/// `code` lets the UI react without parsing English prose.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CmdError {
    pub code: String,
    pub message: String,
}

impl CmdError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.to_owned(), message: message.into() }
    }

    pub fn input(message: impl Into<String>) -> Self {
        Self::new("input", message)
    }

    pub fn locked() -> Self {
        Self::new("locked", "The vault is locked. Enter your passphrase to continue.")
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal", message)
    }
}

impl std::fmt::Display for CmdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CmdError {}

fn sentence(message: String) -> String {
    let mut chars = message.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => message,
    }
}

impl From<proofcore::Error> for CmdError {
    fn from(e: proofcore::Error) -> Self {
        use proofcore::Error::*;
        match e {
            Unlock => Self::new("unlock", "Wrong passphrase, or the vault data is damaged."),
            Suspended => Self::new(
                "suspended",
                "Registration is suspended because the timestamp network is halted. Earlier projects are safe.",
            ),
            Input(m) => Self::new("input", sentence(m)),
            NotFound(m) => Self::new("not_found", format!("Not found: {m}")),
            Network(m) => Self::new("network", format!("Network error: {m}")),
            Crypto(m) => Self::new("crypto", format!("Cryptographic check failed: {m}")),
            Format(m) => Self::new("format", format!("Malformed data: {m}")),
            Io(e) => Self::new("io", format!("File error: {e}")),
            Zip(e) => Self::new("zip", format!("Archive error: {e}")),
        }
    }
}
