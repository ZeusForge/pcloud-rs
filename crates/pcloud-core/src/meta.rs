//! Folder/file metadata from `listfolder` / `stat`.

use crate::crypto::layout;
use crate::error::{Error, Result};
use crate::ids::{FileId, FolderId};
use crate::proto::Value;
use serde::Serialize;

/// Folder flags as derived by the C client (pfolder.h:37-43, pdiff.c:748-766).
pub mod flags {
    pub const ENCRYPTED: u32 = 1;
    pub const PUBLIC_ROOT: u32 = 4;
    pub const BACKUP_DEVICE_LIST: u32 = 8;
    pub const BACKUP_DEVICE: u32 = 16;
    pub const BACKUP_ROOT: u32 = 32;
    pub const BACKUP: u32 = 64;
    /// Folders that must never be moved out of their parent (pfs.c:2737).
    pub const UNMOVABLE: u32 = PUBLIC_ROOT | BACKUP_DEVICE_LIST | BACKUP_DEVICE | BACKUP_ROOT;
    /// Any backup-related flag: nothing is moved into or out of these (pfs.c:2690).
    pub const ANY_BACKUP: u32 = BACKUP_DEVICE_LIST | BACKUP_DEVICE | BACKUP_ROOT | BACKUP;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "lowercase")]
pub enum EntryId {
    Folder(FolderId),
    File(FileId),
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub id: EntryId,
    /// Display name (decrypted for entries inside a Crypto Folder).
    pub name: String,
    /// Name as stored on the server (base32 ciphertext for encrypted entries).
    #[serde(skip)]
    pub raw_name: String,
    pub is_folder: bool,
    /// Plaintext size for files (derived from the encrypted size for encrypted files).
    pub size: Option<u64>,
    /// Size of the object on the server.
    pub remote_size: Option<u64>,
    /// Revision hash used by `readfile`.
    pub hash: Option<u64>,
    pub created: Option<u64>,
    pub modified: Option<u64>,
    pub encrypted: bool,
    pub parent: Option<FolderId>,
    /// Set when the encrypted name could not be decrypted.
    pub name_error: Option<String>,
    /// [`flags`] bits (encrypted, public root, backup roles).
    #[serde(skip)]
    pub flags: u32,
}

impl Entry {
    pub fn folder_id(&self) -> Option<FolderId> {
        match self.id {
            EntryId::Folder(f) => Some(f),
            EntryId::File(_) => None,
        }
    }
    pub fn file_id(&self) -> Option<FileId> {
        match self.id {
            EntryId::File(f) => Some(f),
            EntryId::Folder(_) => None,
        }
    }

    pub fn has_flag(&self, f: u32) -> bool {
        self.flags & f != 0
    }

    /// Parse one metadata hash. Names are taken verbatim; callers decrypt them.
    pub fn from_meta(m: &Value) -> Result<Entry> {
        let is_folder = m.bool_or("isfolder", false);
        let id = if is_folder { EntryId::Folder(FolderId(m.num("folderid")?)) } else { EntryId::File(FileId(m.num("fileid")?)) };
        let raw_name = m.string("name")?.to_string();
        let encrypted = m.bool_or("encrypted", false);
        let remote_size = if is_folder { None } else { m.opt_num("size") };
        let size = match (remote_size, encrypted) {
            (Some(s), true) => Some(layout::plain_size(s).map_err(Error::Crypto)?),
            (s, _) => s,
        };
        Ok(Entry {
            id,
            name: raw_name.clone(),
            raw_name,
            is_folder,
            size,
            remote_size,
            hash: m.opt_num("hash"),
            created: m.opt_num("created"),
            modified: m.opt_num("modified"),
            encrypted,
            parent: m.opt_num("parentfolderid").map(FolderId),
            name_error: None,
            flags: Self::meta_flags(m),
        })
    }

    /// extract_meta_folder_flags (pdiff.c:748-766).
    fn meta_flags(m: &Value) -> u32 {
        let mut f = 0;
        for (key, bit) in [
            ("encrypted", flags::ENCRYPTED),
            ("ispublicroot", flags::PUBLIC_ROOT),
            ("isbackupdevicelist", flags::BACKUP_DEVICE_LIST),
            ("isbackupdevice", flags::BACKUP_DEVICE),
            ("isbackuproot", flags::BACKUP_ROOT),
            ("isbackup", flags::BACKUP),
        ] {
            if m.bool_or(key, false) {
                f |= bit;
            }
        }
        f
    }
}
