//! Proof-of-existence core. See SPEC.md for the byte-level format.
#![forbid(unsafe_code)]

pub mod anchors;
pub mod backup;
pub mod bundle;
pub mod cbor;
pub mod crypto;
pub mod error;
pub mod files;
pub mod merkle;
pub mod model;
pub mod network;
pub mod seal;
pub mod vault;
pub mod verify;

pub use error::{Error, Result};
