//! Crypto Folder cryptography (pcrypto.c, pcloudcrypto.c, pfscrypto.c).
//!
//! * [`symkey`]   – per-folder / per-file symmetric keys (`sym_key_ver1`, 168 bytes), generation.
//! * [`name`]     – file/folder name cipher (base32 output).
//! * [`sector`]   – the real sector cipher: AES-256-CBC with ciphertext stealing,
//!   HMAC-SHA512 authentication.
//! * [`layout`]   – encrypted file layout (data sectors + interleaved auth tree).
//! * [`reader`]   – verified whole-file / range reader.
//! * [`writer`]   – whole-object and streaming encryptors (uploads).
//! * [`userkeys`] – user RSA key pair: download format, PBKDF2 + CTR unwrap.
//! * [`context`]  – unlocked crypto state with bounded key caches.

pub mod context;
pub mod layout;
pub mod name;
pub mod reader;
pub mod sector;
pub mod symkey;
pub mod userkeys;
pub mod writer;

pub use context::CryptoContext;
pub use symkey::KeyCipher;
