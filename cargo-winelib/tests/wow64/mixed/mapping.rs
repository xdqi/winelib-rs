//! Bind COFF lookup to the trusted Wine installation mounted by the test runner.
use super::native::{self, Initializers, Plan};
use std::fs::{self, File};
use std::io::Read;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

struct Mapping<'a> {
    range: Range<u64>,
    perms: &'a str,
    offset: u64,
    device: &'a str,
    inode: u64,
    path: &'a str,
}

fn mapping(maps: &str, address: u64) -> Option<Mapping<'_>> {
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (start, end) = fields.next()?.split_once('-')?;
        let hex = |s| u64::from_str_radix(s, 16).ok();
        let range = hex(start)?..hex(end)?;
        if range.contains(&address) {
            let m = Mapping {
                range,
                perms: fields.next()?,
                offset: hex(fields.next()?)?,
                device: fields.next()?,
                inode: fields.next()?.parse().ok()?,
                path: fields.next()?,
            };
            // This probe deliberately rejects deleted files and ambiguous paths.
            return fields.next().is_none().then_some(m);
        }
    }
    None
}

// Btrfs can report different device IDs in fstat and /proc/self/maps. Compare
// two maps entries instead: Wine's code and a read-only view of the opened fd.
fn matches_file(file: &File, code: &Mapping<'_>) -> Option<()> {
    unsafe extern "C" {
        fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
        fn munmap(addr: *mut u8, len: usize) -> i32;
    }
    const PAGE: usize = 4096;
    // SAFETY: file stays open and we never dereference the private mapping.
    let ptr = unsafe { mmap(std::ptr::null_mut(), PAGE, 1, 2, file.as_raw_fd(), 0) };
    if ptr.addr() == usize::MAX {
        return None;
    }
    let maps = fs::read_to_string("/proc/self/maps");
    // SAFETY: release just the page we mapped, even on a maps read failure.
    if unsafe { munmap(ptr, PAGE) } != 0 {
        return None;
    }
    let maps = maps.ok()?;
    let view = mapping(&maps, ptr.addr() as u64)?;
    (view.range.start == ptr.addr() as u64
        && view.perms == "r--p"
        && view.offset == 0
        && view.device == code.device
        && view.inode == code.inode
        && view.path == code.path)
        .then_some(())
}

pub fn initializers(plan: Plan, base: u64, exports: [u64; 2]) -> Option<Initializers> {
    let maps = fs::read_to_string("/proc/self/maps").ok()?;
    let code = mapping(&maps, exports[0])?;
    if !code.path.ends_with("/ntdll.dll")
        || code.perms != "r-xp"
        || code.inode == 0
        || code.range.start.checked_sub(code.offset)? != base
    {
        return None;
    }
    let file = File::open(code.path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.ino() != code.inode || meta.len() > 32 * 1024 * 1024 {
        return None;
    }
    matches_file(&file, &code)?;
    let mut bytes = Vec::new();
    file.take(meta.len()).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 != meta.len() {
        return None;
    }
    native::resolve(&bytes, plan, base, exports, code.range)
}
