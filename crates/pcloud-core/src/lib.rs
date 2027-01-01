//! pcloud-core: pCloud binapi protocol, TLS transport, authentication,
//! Crypto Folder cryptography, the Crypto Folder passphrase sources
//! ([`passphrase`]: prompt, OS keyring, systemd credential, file) and
//! high-level operations.
//!
//! Every API command sent through [`api::ApiClient`] must be on an explicit
//! allowlist: [`api::READ_ONLY_COMMANDS`] for reads, [`api::WRITE_COMMANDS`]
//! for mutations and [`api::DELETE_COMMANDS`] behind an explicit
//! [`api::DeleteGuard`]. Anything else is refused before it reaches the network.

#![forbid(unsafe_code)]

pub mod api;
pub mod auth;
pub mod batch;
pub mod codec;
pub mod crypto;
pub mod error;
pub mod ids;
pub mod meta;
pub mod net;
pub mod ops;
pub mod passphrase;
pub mod proto;
pub mod secret;
pub mod state;
pub mod transport;

pub use error::{ConnectError, ConnectKind, ConnectStage, CryptoError, Error, Result};
pub use ids::{FileId, FolderId};
