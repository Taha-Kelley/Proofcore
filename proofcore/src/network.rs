//! Registration state machine (spec §5). There is no remote kill switch: the only
//! declared halt is a constant shipped inside a signed app update.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkState {
    #[default]
    Normal,
    /// Sources unreachable or inconclusive. Registration allowed, proofs queued.
    Offline,
    /// The timestamp network has halted. New registrations are refused.
    Suspended,
    /// An update added a replacement anchor network.
    Migrated,
}

impl NetworkState {
    pub fn code(self) -> u64 {
        self as u64
    }
    pub fn from_code(c: u64) -> Self {
        match c {
            1 => Self::Offline,
            2 => Self::Suspended,
            3 => Self::Migrated,
            _ => Self::Normal,
        }
    }
}

pub struct Policy {
    pub declared_halt: bool,
    pub replacement_anchor: Option<&'static str>,
}

/// Change only in a released update.
pub const POLICY: Policy = Policy { declared_halt: false, replacement_anchor: None };

pub const STALE_SECONDS: u64 = 24 * 3600;
pub const MIN_SOURCES: usize = 3;

/// `block_times`: newest block time from each independent source that answered.
pub fn next_state(prev: NetworkState, block_times: &[u64], now: u64, policy: &Policy) -> NetworkState {
    if policy.replacement_anchor.is_some() {
        return NetworkState::Migrated;
    }
    if policy.declared_halt {
        return NetworkState::Suspended;
    }
    let reachable = block_times.len();
    let fresh = block_times.iter().filter(|&&t| t.saturating_add(STALE_SECONDS) >= now).count();
    if reachable >= MIN_SOURCES && fresh == 0 {
        NetworkState::Suspended
    } else if prev == NetworkState::Suspended {
        // Lifting a suspension needs the same quorum, with a fresh majority.
        if reachable >= MIN_SOURCES && fresh * 2 > reachable {
            NetworkState::Normal
        } else {
            NetworkState::Suspended
        }
    } else if fresh > 0 {
        NetworkState::Normal
    } else {
        NetworkState::Offline
    }
}
