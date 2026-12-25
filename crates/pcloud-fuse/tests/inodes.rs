//! Inode table: stable inode <-> folder/file id mapping, lookup counts,
//! pending (not yet uploaded) files, and the directory listing cache with
//! its TTL and generation check.

use pcloud_core::ids::{FileId, FolderId};
use pcloud_core::meta::{Entry, EntryId};
use pcloud_fuse::inodes::{InodeTable, LocalAttr, Remote, MAX_LISTINGS, ROOT_INO};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(5);

fn entry(id: EntryId, name: &str, parent: u64, size: Option<u64>) -> Entry {
    Entry {
        id,
        name: name.into(),
        raw_name: name.into(),
        is_folder: matches!(id, EntryId::Folder(_)),
        size,
        remote_size: size,
        hash: size.map(|s| s + 1000),
        created: Some(1_700_000_000),
        modified: Some(1_700_000_100),
        encrypted: false,
        parent: Some(FolderId(parent)),
        name_error: None,
        flags: 0,
    }
}

fn folder(id: u64, name: &str, parent: u64) -> Entry {
    entry(EntryId::Folder(FolderId(id)), name, parent, None)
}

fn file(id: u64, name: &str, parent: u64, size: u64) -> Entry {
    entry(EntryId::File(FileId(id)), name, parent, Some(size))
}

fn root_entry() -> Entry {
    folder(0, "", 0)
}

#[test]
fn root_is_inode_1_for_folder_0() {
    let t = InodeTable::new(TTL);
    assert_eq!(ROOT_INO, 1);
    assert_eq!(t.ino_of(Remote::Folder(FolderId::ROOT)), Some(ROOT_INO));
    let r = t.get(ROOT_INO).unwrap();
    assert!(r.is_dir && !r.is_pending() && !r.detached);
    assert_eq!(r.parent, ROOT_INO);
    assert_eq!(t.len(), 1);
    assert_eq!(t.ttl(), TTL);
}

#[test]
fn upsert_is_stable_and_inode_numbers_are_never_reused() {
    let mut t = InodeTable::new(TTL);
    let now = Instant::now();
    let docs = t.upsert(ROOT_INO, &folder(1, "Documents", 0), now);
    let hello = t.upsert(docs, &file(50, "hello.txt", 1, 19), now);
    assert!(docs > ROOT_INO && hello > docs);
    // the same remote id keeps its inode; metadata is refreshed
    assert_eq!(t.upsert(docs, &file(50, "hello renamed.txt", 1, 20), now), hello);
    let n = t.get(hello).unwrap();
    assert_eq!((n.name.as_str(), n.parent), ("hello renamed.txt", docs));
    assert_eq!(n.entry.as_ref().unwrap().size, Some(20));
    // a file and a folder with the same number are different objects
    let one = t.upsert(docs, &file(1, "one", 1, 1), now);
    assert_ne!(one, docs);
    assert_eq!(t.ino_of(Remote::Folder(FolderId(1))), Some(docs));
    assert_eq!(t.ino_of(Remote::File(FileId(1))), Some(one));
    // a forgotten node goes away, and a new lookup gets a fresh number
    t.lookup_inc(hello);
    assert!(t.forget(hello, 1));
    assert!(t.get(hello).is_none());
    assert_eq!(t.ino_of(Remote::File(FileId(50))), None);
    let again = t.upsert(docs, &file(50, "hello.txt", 1, 19), now);
    assert!(again > one, "inode numbers are not reused");
}

#[test]
fn forget_honours_lookup_counts_open_handles_and_the_root() {
    let mut t = InodeTable::new(TTL);
    let x = t.upsert(ROOT_INO, &file(7, "x", 0, 1), Instant::now());
    t.lookup_inc(x);
    t.lookup_inc(x);
    assert!(!t.forget(x, 1));
    assert_eq!(t.get(x).unwrap().nlookup, 1);
    t.get_mut(x).unwrap().open = 1;
    assert!(!t.forget(x, 1), "an open file stays");
    assert_eq!(t.get(x).unwrap().nlookup, 0);
    t.get_mut(x).unwrap().open = 0;
    assert!(t.forget(x, 0));
    assert!(t.get(x).is_none());
    assert!(!t.forget(ROOT_INO, 1000));
    assert!(t.get(ROOT_INO).is_some(), "the root is never forgotten");
    assert!(!t.forget(424_242, 1), "unknown inodes are ignored");
}

#[test]
fn pending_files_become_remote_on_set_entry() {
    let mut t = InodeTable::new(TTL);
    let now = Instant::now();
    let p = t.add_pending(ROOT_INO, "new.txt", false, 1_234);
    let n = t.get(p).unwrap();
    assert!(n.is_pending() && !n.is_dir && n.entry.is_none());
    assert_eq!(n.local, Some(LocalAttr { size: 0, mtime: 1_234 }));
    assert_eq!(t.pending_child(ROOT_INO, "new.txt"), Some(p));
    assert_eq!(t.pending_child(ROOT_INO, "other"), None);
    assert_eq!(t.pending_child(p, "new.txt"), None);
    let q = t.add_pending(ROOT_INO, "second.txt", true, 1);
    assert_eq!(t.pending_children(ROOT_INO), vec![p, q]);
    assert!(t.get(q).unwrap().encrypted);

    t.set_entry(p, &file(77, "new.txt", 0, 3), now);
    assert!(!t.get(p).unwrap().is_pending());
    assert_eq!(t.ino_of(Remote::File(FileId(77))), Some(p));
    assert_eq!(t.pending_child(ROOT_INO, "new.txt"), None);
    assert_eq!(t.pending_children(ROOT_INO), vec![q]);
    // a later listing finds the same inode
    assert_eq!(t.upsert(ROOT_INO, &file(77, "new.txt", 0, 3), now), p);
}

#[test]
fn set_entry_moves_the_remote_id_and_detaches_a_stale_claimant() {
    let mut t = InodeTable::new(TTL);
    let now = Instant::now();
    let a = t.upsert(ROOT_INO, &file(10, "a", 0, 1), now);
    let b = t.upsert(ROOT_INO, &file(11, "b", 0, 1), now);
    t.lookup_inc(b); // the kernel still references b
    // a's content now lives in b's file (rename over b): a owns id 11
    t.set_entry(a, &file(11, "b", 0, 1), now);
    assert_eq!(t.ino_of(Remote::File(FileId(11))), Some(a));
    assert_eq!(t.ino_of(Remote::File(FileId(10))), None);
    assert!(t.get(b).unwrap().detached, "the replaced node is detached but lives while referenced");
    assert!(t.forget(b, 1));
    assert!(t.get(b).is_none());
    assert_eq!(t.ino_of(Remote::File(FileId(11))), Some(a), "forgetting the old node keeps the new mapping");
}

#[test]
fn detach_hides_nodes_and_drops_unreferenced_ones() {
    let mut t = InodeTable::new(TTL);
    let now = Instant::now();
    let d = t.upsert(ROOT_INO, &folder(5, "dir", 0), now);
    t.store_empty_listing(d, folder(5, "dir", 0), now);
    let f = t.upsert(d, &file(6, "f", 5, 1), now);
    t.lookup_inc(d);
    t.detach(d);
    assert!(t.get(d).unwrap().detached);
    assert!(t.any_listing(d).is_none(), "a detached directory's listing is dropped");
    assert_eq!(t.ino_of(Remote::Folder(FolderId(5))), None);
    t.detach(f);
    assert!(t.get(f).is_none(), "unreferenced: removed at once");
    t.detach(ROOT_INO);
    assert!(!t.get(ROOT_INO).unwrap().detached);
    // the id can show up again (say a removal failed ambiguously): it gets a
    // new inode, and the detached one lives until the kernel forgets it
    let d2 = t.upsert(ROOT_INO, &folder(5, "dir", 0), now);
    assert_ne!(d2, d);
    assert!(t.get(d).unwrap().detached && !t.get(d2).unwrap().detached);
    assert!(t.forget(d, 1));
    assert_eq!(t.ino_of(Remote::Folder(FolderId(5))), Some(d2));
    // a detached pending file is no longer found by name
    let p = t.add_pending(ROOT_INO, "p", false, 0);
    t.lookup_inc(p);
    t.detach(p);
    assert_eq!(t.pending_child(ROOT_INO, "p"), None);
    assert!(t.get(p).is_some());
}

#[test]
fn rename_and_ancestry() {
    let mut t = InodeTable::new(TTL);
    let now = Instant::now();
    let a = t.upsert(ROOT_INO, &folder(1, "a", 0), now);
    let b = t.upsert(a, &folder(2, "b", 1), now);
    let c = t.upsert(b, &file(3, "c", 2, 1), now);
    assert!(t.is_ancestor(ROOT_INO, c));
    assert!(t.is_ancestor(a, c));
    assert!(t.is_ancestor(b, b));
    assert!(!t.is_ancestor(b, a));
    assert!(!t.is_ancestor(c, a));
    assert!(!t.is_ancestor(5555, c));
    t.rename(b, ROOT_INO, "b moved");
    let n = t.get(b).unwrap();
    assert_eq!((n.parent, n.name.as_str()), (ROOT_INO, "b moved"));
    assert!(!t.is_ancestor(a, c));
    assert!(t.is_ancestor(b, c));
}

#[test]
fn listings_expire_after_the_ttl() {
    let mut t = InodeTable::new(TTL);
    let now = Instant::now();
    let entries = Arc::new(vec![folder(7, "sub", 0), file(8, "x", 0, 5)]);
    assert!(t.store_listing(ROOT_INO, t.dir_gen(ROOT_INO), root_entry(), entries, now));
    let l = t.fresh_listing(ROOT_INO, now).unwrap();
    assert_eq!((l.entries.len(), l.subdirs()), (2, 1));
    assert!(t.fresh_listing(ROOT_INO, now + Duration::from_secs(4)).is_some());
    assert!(t.fresh_listing(ROOT_INO, now + TTL).is_none());
    assert!(t.any_listing(ROOT_INO).is_some(), "an expired listing still serves attributes");
    // the directory's own metadata comes with its listing
    assert!(t.get(ROOT_INO).unwrap().entry.is_some());
    t.invalidate_dir(ROOT_INO);
    assert!(t.any_listing(ROOT_INO).is_none());
}

#[test]
fn a_listing_fetched_across_a_local_change_is_not_stored() {
    let mut t = InodeTable::new(TTL);
    let now = Instant::now();
    let gen = t.dir_gen(ROOT_INO);
    // a local mkdir lands while a listing request is in flight
    t.dir_upsert_entry(ROOT_INO, &folder(9, "new", 0));
    assert!(t.dir_gen(ROOT_INO) > gen);
    assert!(!t.store_listing(ROOT_INO, gen, root_entry(), Arc::new(vec![]), now), "a stale listing must not hide the change");
    assert!(t.any_listing(ROOT_INO).is_none());
    let gen = t.dir_gen(ROOT_INO);
    assert!(t.store_listing(ROOT_INO, gen, root_entry(), Arc::new(vec![folder(9, "new", 0)]), now));
    let gen = t.dir_gen(ROOT_INO);
    t.dir_remove_entry(ROOT_INO, Remote::Folder(FolderId(9)));
    assert!(!t.store_listing(ROOT_INO, gen, root_entry(), Arc::new(vec![folder(9, "new", 0)]), now));
    assert!(t.fresh_listing(ROOT_INO, now).unwrap().entries.is_empty());
    assert!(!t.store_listing(4242, 0, root_entry(), Arc::new(vec![]), now), "unknown directory");
}

#[test]
fn cached_listings_are_updated_in_place() {
    let mut t = InodeTable::new(TTL);
    let now = Instant::now();
    let gen = t.dir_gen(ROOT_INO);
    t.store_listing(ROOT_INO, gen, root_entry(), Arc::new(vec![file(1, "a", 0, 1), file(2, "b", 0, 1)]), now);
    t.dir_upsert_entry(ROOT_INO, &file(3, "c", 0, 1));
    t.dir_upsert_entry(ROOT_INO, &file(1, "a", 0, 99)); // same id: replaced
    t.dir_upsert_entry(ROOT_INO, &file(4, "b", 0, 1)); // same name: replaced
    t.dir_remove_entry(ROOT_INO, Remote::File(FileId(3)));
    let l = t.fresh_listing(ROOT_INO, now).expect("in-place updates keep the listing fresh");
    let mut v: Vec<(String, Entry)> = l.entries.iter().map(|e| (e.name.clone(), e.clone())).collect();
    v.sort_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(v.len(), 2);
    assert_eq!((v[0].0.as_str(), v[0].1.size), ("a", Some(99)));
    assert_eq!((v[1].0.as_str(), v[1].1.file_id()), ("b", Some(FileId(4))));
    // updates to a directory without a cached listing only bump its generation
    let d = t.upsert(ROOT_INO, &folder(20, "d", 0), now);
    let g = t.dir_gen(d);
    t.dir_upsert_entry(d, &file(21, "x", 20, 1));
    assert!(t.any_listing(d).is_none());
    assert_eq!(t.dir_gen(d), g + 1);
}

#[test]
fn store_listing_refreshes_children_unless_modified_locally() {
    let mut t = InodeTable::new(TTL);
    let now = Instant::now();
    let a = t.upsert(ROOT_INO, &file(1, "a", 0, 1), now);
    let b = t.upsert(ROOT_INO, &file(2, "b", 0, 1), now);
    t.get_mut(b).unwrap().local = Some(LocalAttr { size: 42, mtime: 7 });
    let gen = t.dir_gen(ROOT_INO);
    assert!(t.store_listing(ROOT_INO, gen, root_entry(), Arc::new(vec![file(1, "a2", 0, 10), file(2, "b", 0, 20)]), now));
    assert_eq!(t.get(a).unwrap().name, "a2");
    assert_eq!(t.get(a).unwrap().entry.as_ref().unwrap().size, Some(10));
    assert_eq!(t.get(b).unwrap().entry.as_ref().unwrap().size, Some(1), "a locally modified file keeps its state");
    // upsert does not overwrite local state either
    t.upsert(ROOT_INO, &file(2, "b", 0, 30), now);
    assert_eq!(t.get(b).unwrap().entry.as_ref().unwrap().size, Some(1));
    // entries whose names could not be decrypted are ignored
    let mut bad = file(1, "", 0, 5);
    bad.name_error = Some("undecryptable".into());
    let gen = t.dir_gen(ROOT_INO);
    t.store_listing(ROOT_INO, gen, root_entry(), Arc::new(vec![bad]), now);
    assert_eq!(t.get(a).unwrap().name, "a2");
}

#[test]
fn cached_listings_are_bounded() {
    let mut t = InodeTable::new(TTL);
    let now = Instant::now();
    let add = |t: &mut InodeTable, id: u64, at: Instant| {
        let d = t.upsert(ROOT_INO, &folder(id, &format!("d{id}"), 0), at);
        let gen = t.dir_gen(d);
        assert!(t.store_listing(d, gen, folder(id, &format!("d{id}"), 0), Arc::new(vec![]), at));
        d
    };
    // a walk over more directories than the cap, all within the TTL
    let mut last = 0;
    for i in 0..MAX_LISTINGS as u64 + 10 {
        last = add(&mut t, 10 + i, now);
        assert!(t.listing_count() <= MAX_LISTINGS);
    }
    assert!(t.fresh_listing(last, now).is_some(), "the newest listing is kept");
    // later on, expired listings go first
    let old = t.listing_count();
    let later = now + TTL * 2;
    let need = MAX_LISTINGS + 1 - old;
    for j in 0..need as u64 {
        add(&mut t, 100_000 + j, later);
    }
    assert_eq!(t.listing_count(), need, "only the fresh listings remain");
}

#[test]
fn sweep_is_a_no_op_below_the_soft_limit() {
    let mut t = InodeTable::new(TTL);
    let now = Instant::now();
    for i in 0..10 {
        t.upsert(ROOT_INO, &file(100 + i, &format!("f{i}"), 0, 1), now);
    }
    assert_eq!(t.sweep(), 0);
    assert_eq!(t.len(), 11);
    assert!(!t.is_empty());
}
