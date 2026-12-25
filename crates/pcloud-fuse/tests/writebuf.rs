//! Write buffers: in memory up to a limit, then an unnamed 0600 temp file.

use pcloud_fuse::writebuf::WriteBuf;
use std::io::Read;
use std::path::Path;

fn content(b: &WriteBuf) -> Vec<u8> {
    let mut v = Vec::new();
    b.reader().read_to_end(&mut v).unwrap();
    v
}

fn entries(dir: &Path) -> usize {
    std::fs::read_dir(dir).unwrap().count()
}

#[test]
fn in_memory_writes_gaps_and_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = WriteBuf::new(dir.path(), 1 << 20);
    assert!(b.is_empty());
    b.write_at(0, b"hello").unwrap();
    b.write_at(10, b"world").unwrap();
    assert_eq!(b.len(), 15);
    assert_eq!(b.read_at(0, 100).unwrap(), b"hello\0\0\0\0\0world", "a gap reads as zeros");
    assert_eq!(b.read_at(13, 10).unwrap(), b"ld");
    assert!(b.read_at(15, 10).unwrap().is_empty());
    assert!(b.read_at(3, 0).unwrap().is_empty());
    b.write_at(3, b"LO WO").unwrap();
    assert_eq!(b.len(), 15);
    b.truncate(4).unwrap();
    assert_eq!(b.read_at(0, 100).unwrap(), b"helL");
    b.truncate(6).unwrap();
    assert_eq!(b.read_at(0, 100).unwrap(), b"helL\0\0", "cut bytes never come back");
    b.append(b"!").unwrap();
    assert_eq!(content(&b), b"helL\0\0!");
    b.truncate(0).unwrap();
    assert!(b.is_empty() && content(&b).is_empty());
    assert!(!b.is_spilled());
    assert_eq!(entries(dir.path()), 0);
}

#[test]
fn spills_to_an_unnamed_temp_file_past_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = WriteBuf::new(dir.path(), 16);
    b.write_at(0, b"0123456789").unwrap();
    assert!(!b.is_spilled());
    b.write_at(8, b"abcdefghij").unwrap();
    assert!(b.is_spilled());
    assert_eq!(b.len(), 18);
    assert_eq!(b.read_at(0, 100).unwrap(), b"01234567abcdefghij");
    assert_eq!(entries(dir.path()), 0, "the spill file has no name");

    let data: Vec<u8> = (0..300_000u32).map(|i| (i.wrapping_mul(7) % 251) as u8).collect();
    let mut b = WriteBuf::new(dir.path(), 4096);
    for c in data.chunks(10_000) {
        b.append(c).unwrap();
    }
    assert!(b.is_spilled());
    assert!(content(&b) == data);
    assert!(b.read_at(123_456, 1000).unwrap() == data[123_456..124_456]);
    b.truncate(5).unwrap();
    assert_eq!(b.read_at(0, 10).unwrap(), &data[..5]);
    b.truncate(8).unwrap();
    assert_eq!(b.read_at(0, 10).unwrap(), [&data[..5], &[0, 0, 0][..]].concat());
    drop(b);
    assert_eq!(entries(dir.path()), 0);
}

#[test]
fn growing_past_the_limit_by_truncate_spills_too() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = WriteBuf::new(dir.path(), 16);
    b.write_at(0, b"abc").unwrap();
    b.truncate(1000).unwrap();
    assert!(b.is_spilled());
    assert_eq!(b.len(), 1000);
    assert_eq!(b.read_at(0, 4).unwrap(), b"abc\0");
    assert_eq!(b.read_at(990, 100).unwrap(), vec![0u8; 10]);
}

#[test]
fn bad_offsets_and_spool_directories_fail_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = WriteBuf::new(dir.path(), 16);
    assert!(b.write_at(u64::MAX, b"x").is_err());
    assert!(b.is_empty());
    let mut b = WriteBuf::new(&dir.path().join("missing"), 4);
    b.write_at(0, b"1234").unwrap();
    assert!(b.write_at(4, b"5").is_err(), "cannot spill");
    assert_eq!(b.read_at(0, 10).unwrap(), b"1234", "the content is kept");
}
