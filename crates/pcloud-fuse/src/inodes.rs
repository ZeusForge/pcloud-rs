//! Inode table and directory listing cache.
//!
//! Inode numbers are allocated sequentially and never reused (generation 0);
//! `FUSE_ROOT_ID` (1) is the root folder 0. Each node maps to a remote
//! folder or file id (or none, for a file created locally and not uploaded
//! yet) and tracks its parent inode, plaintext name, kind, encryption, last
//! known server metadata and kernel lookup count.
//!
//! Directory listings are cached for a short TTL. Local mutations update the
//! cached listing in place and bump a per-directory generation, so a listing
//! fetched concurrently with a mutation is never stored over it.

use pcloud_core::ids::{FileId, FolderId};
use pcloud_core::meta::{Entry, EntryId};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const ROOT_INO: u64 = 1;
/// Past this many nodes, nodes the kernel no longer references are dropped.
pub const SOFT_LIMIT: usize = 200_000;
/// Most directory listings kept. Past it, expired listings are dropped first,
/// then the oldest, so a full tree walk cannot grow memory without bound.
pub const MAX_LISTINGS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Remote {
    Folder(FolderId),
    File(FileId),
}

impl Remote {
    pub fn of(e: &Entry) -> Remote {
        match e.id {
            EntryId::Folder(f) => Remote::Folder(f),
            EntryId::File(f) => Remote::File(f),
        }
    }
    pub fn file(self) -> Option<FileId> {
        match self {
            Remote::File(f) => Some(f),
            Remote::Folder(_) => None,
        }
    }
    pub fn folder(self) -> Option<FolderId> {
        match self {
            Remote::Folder(f) => Some(f),
            Remote::File(_) => None,
        }
    }
}

/// Size and mtime of a file whose content is being modified locally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalAttr {
    pub size: u64,
    pub mtime: u64,
}

#[derive(Clone, Debug)]
pub struct Node {
    pub ino: u64,
    pub parent: u64,
    /// Plaintext name (decrypted inside the Crypto Folder).
    pub name: String,
    pub is_dir: bool,
    pub encrypted: bool,
    /// `None`: created locally, not uploaded yet.
    pub remote: Option<Remote>,
    /// Last known server metadata.
    pub entry: Option<Entry>,
    pub fetched: Option<Instant>,
    /// Kernel references (lookups minus forgets).
    pub nlookup: u64,
    /// Open file handles.
    pub open: u32,
    /// Overrides size/mtime while the content is modified locally.
    pub local: Option<LocalAttr>,
    /// Unlinked or replaced: no longer found by name or id.
    pub detached: bool,
}

impl Node {
    pub fn is_pending(&self) -> bool {
        self.remote.is_none()
    }
}

#[derive(Clone, Debug)]
pub struct Listing {
    pub fetched: Instant,
    /// The listed folder's own metadata (its name may be the raw wire name).
    pub folder: Entry,
    pub entries: Arc<Vec<Entry>>,
}

impl Listing {
    pub fn subdirs(&self) -> u32 {
        self.entries.iter().filter(|e| e.is_folder).count() as u32
    }
}

pub struct InodeTable {
    nodes: HashMap<u64, Node>,
    by_remote: HashMap<Remote, u64>,
    pending: HashSet<u64>,
    dirs: HashMap<u64, Listing>,
    gens: HashMap<u64, u64>,
    next_ino: u64,
    ttl: Duration,
}

impl InodeTable {
    pub fn new(ttl: Duration) -> Self {
        let root = Node {
            ino: ROOT_INO,
            parent: ROOT_INO,
            name: String::new(),
            is_dir: true,
            encrypted: false,
            remote: Some(Remote::Folder(FolderId::ROOT)),
            entry: None,
            fetched: None,
            nlookup: 0,
            open: 0,
            local: None,
            detached: false,
        };
        let mut nodes = HashMap::new();
        nodes.insert(ROOT_INO, root);
        let mut by_remote = HashMap::new();
        by_remote.insert(Remote::Folder(FolderId::ROOT), ROOT_INO);
        InodeTable { nodes, by_remote, pending: HashSet::new(), dirs: HashMap::new(), gens: HashMap::new(), next_ino: ROOT_INO + 1, ttl }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn get(&self, ino: u64) -> Option<&Node> {
        self.nodes.get(&ino)
    }

    pub fn get_mut(&mut self, ino: u64) -> Option<&mut Node> {
        self.nodes.get_mut(&ino)
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn ino_of(&self, r: Remote) -> Option<u64> {
        self.by_remote.get(&r).copied()
    }

    fn alloc(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino += 1;
        ino
    }

    /// Insert or refresh the node for `e`, a child of directory `parent`.
    pub fn upsert(&mut self, parent: u64, e: &Entry, now: Instant) -> u64 {
        let r = Remote::of(e);
        if let Some(&ino) = self.by_remote.get(&r) {
            if let Some(n) = self.nodes.get_mut(&ino) {
                n.parent = parent;
                n.name = e.name.clone();
                n.is_dir = e.is_folder;
                n.encrypted = e.encrypted;
                if n.local.is_none() {
                    n.entry = Some(e.clone());
                    n.fetched = Some(now);
                }
                n.detached = false;
                return ino;
            }
        }
        let ino = self.alloc();
        self.nodes.insert(
            ino,
            Node {
                ino,
                parent,
                name: e.name.clone(),
                is_dir: e.is_folder,
                encrypted: e.encrypted,
                remote: Some(r),
                entry: Some(e.clone()),
                fetched: Some(now),
                nlookup: 0,
                open: 0,
                local: None,
                detached: false,
            },
        );
        self.by_remote.insert(r, ino);
        ino
    }

    /// A regular file created locally (uploaded on close).
    pub fn add_pending(&mut self, parent: u64, name: &str, encrypted: bool, mtime: u64) -> u64 {
        let ino = self.alloc();
        self.nodes.insert(
            ino,
            Node {
                ino,
                parent,
                name: name.to_string(),
                is_dir: false,
                encrypted,
                remote: None,
                entry: None,
                fetched: None,
                nlookup: 0,
                open: 0,
                local: Some(LocalAttr { size: 0, mtime }),
                detached: false,
            },
        );
        self.pending.insert(ino);
        ino
    }

    pub fn pending_child(&self, parent: u64, name: &str) -> Option<u64> {
        self.pending
            .iter()
            .filter_map(|i| self.nodes.get(i))
            .find(|n| n.parent == parent && n.name == name && !n.detached)
            .map(|n| n.ino)
    }

    pub fn pending_children(&self, parent: u64) -> Vec<u64> {
        let mut v: Vec<u64> =
            self.pending.iter().filter_map(|i| self.nodes.get(i)).filter(|n| n.parent == parent && !n.detached).map(|n| n.ino).collect();
        v.sort_unstable();
        v
    }

    /// New server metadata for `ino` (after an upload, a rename, an mtime
    /// change). A pending node becomes a remote one; another node still
    /// claiming the same remote id is detached.
    pub fn set_entry(&mut self, ino: u64, e: &Entry, now: Instant) {
        let r = Remote::of(e);
        let Some(old) = self.nodes.get(&ino).map(|n| n.remote) else { return };
        if let Some(old) = old.filter(|&o| o != r) {
            if self.by_remote.get(&old) == Some(&ino) {
                self.by_remote.remove(&old);
            }
        }
        if let Some(other) = self.by_remote.get(&r).copied().filter(|&o| o != ino) {
            self.detach(other);
        }
        if let Some(n) = self.nodes.get_mut(&ino) {
            n.remote = Some(r);
            n.entry = Some(e.clone());
            n.fetched = Some(now);
            n.is_dir = e.is_folder;
            n.encrypted = e.encrypted;
        }
        self.by_remote.insert(r, ino);
        self.pending.remove(&ino);
    }

    pub fn lookup_inc(&mut self, ino: u64) {
        if let Some(n) = self.nodes.get_mut(&ino) {
            n.nlookup += 1;
        }
    }

    /// Kernel FORGET. Returns whether the node was dropped.
    pub fn forget(&mut self, ino: u64, nlookup: u64) -> bool {
        if ino == ROOT_INO {
            return false;
        }
        let Some(n) = self.nodes.get_mut(&ino) else { return false };
        n.nlookup = n.nlookup.saturating_sub(nlookup);
        if n.nlookup == 0 && n.open == 0 {
            self.remove(ino);
            return true;
        }
        false
    }

    fn remove(&mut self, ino: u64) {
        if let Some(n) = self.nodes.remove(&ino) {
            if let Some(r) = n.remote {
                if self.by_remote.get(&r) == Some(&ino) {
                    self.by_remote.remove(&r);
                }
            }
        }
        self.pending.remove(&ino);
        self.dirs.remove(&ino);
        self.gens.remove(&ino);
    }

    /// Unlinked, removed or replaced: no longer found by name or remote id.
    /// The node itself lives on while the kernel references it.
    pub fn detach(&mut self, ino: u64) {
        if ino == ROOT_INO {
            return;
        }
        let Some(n) = self.nodes.get_mut(&ino) else { return };
        n.detached = true;
        let (r, unreferenced) = (n.remote, n.nlookup == 0 && n.open == 0);
        if let Some(r) = r {
            if self.by_remote.get(&r) == Some(&ino) {
                self.by_remote.remove(&r);
            }
        }
        self.pending.remove(&ino);
        self.dirs.remove(&ino);
        if unreferenced {
            self.remove(ino);
        }
    }

    pub fn rename(&mut self, ino: u64, parent: u64, name: &str) {
        if let Some(n) = self.nodes.get_mut(&ino) {
            n.parent = parent;
            n.name = name.to_string();
        }
    }

    /// Whether `a` is `b` or an ancestor of `b`.
    pub fn is_ancestor(&self, a: u64, b: u64) -> bool {
        let mut cur = b;
        for _ in 0..=self.nodes.len() {
            if cur == a {
                return true;
            }
            if cur == ROOT_INO {
                return false;
            }
            match self.nodes.get(&cur) {
                Some(n) => cur = n.parent,
                None => return false,
            }
        }
        false
    }

    // ---- listings -------------------------------------------------------

    pub fn fresh_listing(&self, dir: u64, now: Instant) -> Option<&Listing> {
        self.dirs.get(&dir).filter(|l| now.saturating_duration_since(l.fetched) < self.ttl)
    }

    pub fn any_listing(&self, dir: u64) -> Option<&Listing> {
        self.dirs.get(&dir)
    }

    pub fn dir_gen(&self, dir: u64) -> u64 {
        self.gens.get(&dir).copied().unwrap_or(0)
    }

    fn bump(&mut self, dir: u64) {
        *self.gens.entry(dir).or_insert(0) += 1;
    }

    /// Store a listing that was fetched while the directory's generation was
    /// `gen`. Refused (false) when a local change happened in between. Known
    /// child nodes get the fresh metadata (unless modified locally).
    pub fn store_listing(&mut self, dir: u64, gen: u64, folder: Entry, entries: Arc<Vec<Entry>>, now: Instant) -> bool {
        if self.dir_gen(dir) != gen || !self.nodes.contains_key(&dir) {
            return false;
        }
        for e in entries.iter().filter(|e| e.name_error.is_none()) {
            if let Some(&ino) = self.by_remote.get(&Remote::of(e)) {
                if let Some(n) = self.nodes.get_mut(&ino) {
                    if n.local.is_none() && !n.detached {
                        n.entry = Some(e.clone());
                        n.fetched = Some(now);
                        n.parent = dir;
                        n.name = e.name.clone();
                    }
                }
            }
        }
        if let Some(n) = self.nodes.get_mut(&dir) {
            let mut own = folder.clone();
            own.name = n.name.clone();
            n.encrypted = own.encrypted;
            n.entry = Some(own);
            n.fetched = Some(now);
        }
        self.dirs.insert(dir, Listing { fetched: now, folder, entries });
        self.prune_listings(now);
        true
    }

    /// Number of cached directory listings.
    pub fn listing_count(&self) -> usize {
        self.dirs.len()
    }

    /// Keep at most [`MAX_LISTINGS`] listings. A dropped listing is simply
    /// fetched again when needed.
    fn prune_listings(&mut self, now: Instant) {
        if self.dirs.len() <= MAX_LISTINGS {
            return;
        }
        let ttl = self.ttl;
        self.dirs.retain(|_, l| now.saturating_duration_since(l.fetched) < ttl);
        if self.dirs.len() > MAX_LISTINGS {
            // all fresh: drop the older half
            let mut ages: Vec<(Instant, u64)> = self.dirs.iter().map(|(&d, l)| (l.fetched, d)).collect();
            ages.sort_unstable();
            let excess = self.dirs.len() - MAX_LISTINGS / 2;
            for &(_, d) in ages.iter().take(excess) {
                self.dirs.remove(&d);
            }
        }
    }

    /// Forget a cached listing (after an ambiguous failure).
    pub fn invalidate_dir(&mut self, dir: u64) {
        self.dirs.remove(&dir);
        self.bump(dir);
    }

    /// Insert or replace (same id, or same name) an entry of a cached listing.
    pub fn dir_upsert_entry(&mut self, dir: u64, e: &Entry) {
        self.bump(dir);
        if let Some(l) = self.dirs.get_mut(&dir) {
            let v = Arc::make_mut(&mut l.entries);
            v.retain(|x| x.id != e.id && !(x.name_error.is_none() && x.name == e.name));
            v.push(e.clone());
        }
    }

    pub fn dir_remove_entry(&mut self, dir: u64, r: Remote) {
        self.bump(dir);
        if let Some(l) = self.dirs.get_mut(&dir) {
            Arc::make_mut(&mut l.entries).retain(|x| Remote::of(x) != r);
        }
    }

    /// Store an empty listing for a folder that was just created.
    pub fn store_empty_listing(&mut self, dir: u64, folder: Entry, now: Instant) {
        let gen = self.dir_gen(dir);
        self.store_listing(dir, gen, folder, Arc::new(Vec::new()), now);
    }

    /// Past [`SOFT_LIMIT`], drop nodes the kernel does not reference.
    pub fn sweep(&mut self) -> usize {
        if self.nodes.len() <= SOFT_LIMIT {
            return 0;
        }
        let victims: Vec<u64> = self
            .nodes
            .values()
            .filter(|n| n.ino != ROOT_INO && n.nlookup == 0 && n.open == 0 && n.remote.is_some() && n.local.is_none())
            .map(|n| n.ino)
            .collect();
        for &v in &victims {
            self.remove(v);
        }
        victims.len()
    }
}
