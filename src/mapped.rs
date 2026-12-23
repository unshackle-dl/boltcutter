//! A shared writable mapping of a range of a file: its writers share no inode lock, where write() calls into one file
//! queue. A page that the file system cannot store is a SIGBUS, so the caller reserves the blocks or checks the space
//! first.

use std::fs::File;
use std::io;

/// A mapping of len bytes of a file, from skip bytes into its first page.
pub struct Mapped {
    ptr: *mut u8,
    skip: usize,
    len: usize,
}

// SAFETY: any thread may use and unmap a mapping, and slice() leaves shared use to the contract of its caller
unsafe impl Send for Mapped {}
unsafe impl Sync for Mapped {}

impl Mapped {
    /// Maps the len bytes at at of a file open for reading and writing, which must hold them while the mapping lives.
    #[cfg_attr(not(unix), allow(unused_variables))]
    pub fn new(file: &File, at: u64, len: u64) -> io::Result<Mapped> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: sysconf reads no memory
            let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
            let skip = at % page;
            let size = len.checked_add(skip).and_then(|n| usize::try_from(n).ok());
            let (Some(size), Ok(start)) = (size, libc::off_t::try_from(at - skip)) else {
                return Err(io::ErrorKind::FileTooLarge.into());
            };
            let (rw, shared) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED);
            // SAFETY: a new mapping at an address that the kernel picks, so it replaces none
            let ptr = unsafe { libc::mmap(std::ptr::null_mut(), size, rw, shared, file.as_raw_fd(), start) };
            if ptr == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            Ok(Mapped { ptr: ptr.cast(), skip: skip as usize, len: len as usize })
        }
        #[cfg(not(unix))]
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: the borrow of self is exclusive, so no other slice is live
        unsafe { self.slice(0, self.len) }
    }

    /// The size bytes at pos of the mapping; a range past its end panics.
    ///
    /// # Safety
    /// No two live slices overlap.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn slice(&self, pos: u64, size: usize) -> &mut [u8] {
        let pos = usize::try_from(pos).expect("a mapping fits in memory");
        assert!(pos.checked_add(size).is_some_and(|end| end <= self.len), "{size} bytes at {pos} of {}", self.len);
        std::slice::from_raw_parts_mut(self.ptr.add(self.skip + pos), size)
    }
}

#[cfg(unix)]
impl Drop for Mapped {
    fn drop(&mut self) {
        // SAFETY: the mapping that new made, unmapped once, and no slice outlives self
        unsafe { libc::munmap(self.ptr.cast(), self.skip + self.len) };
    }
}

/// Set by a test that maps on any file system, such as a small tmpfs.
#[cfg(test)]
pub static ANY_FS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether reserve() keeps the blocks, so a write into the mapping cannot fail for space: ext4 and XFS. A
/// copy-on-write file system (btrfs, ZFS) allocates at write time, where a full disk would be a SIGBUS. tmpfs
/// reserves too, but zeroing every page first makes the mapping slower there than a write.
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub fn reserves(file: &File) -> bool {
    #[cfg(test)]
    if ANY_FS.load(std::sync::atomic::Ordering::Relaxed) {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: statfs is plain data that fstatfs fills
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: an open file descriptor and a statfs to fill
        if unsafe { libc::fstatfs(file.as_raw_fd(), &mut st) } != 0 {
            return false;
        }
        matches!(st.f_type, libc::EXT4_SUPER_MAGIC | libc::XFS_SUPER_MAGIC)
    }
    #[cfg(not(target_os = "linux"))]
    false
}

/// Allocates the blocks of len bytes at at, and the file grows to hold them. Only Linux can.
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub fn reserve(file: &File, at: u64, len: u64) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let (Ok(at), Ok(len)) = (libc::off_t::try_from(at), libc::off_t::try_from(len)) else {
            return Err(io::ErrorKind::FileTooLarge.into());
        };
        // SAFETY: an open file descriptor; fallocate reads no memory
        if unsafe { libc::fallocate(file.as_raw_fd(), 0, at, len) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn mapped(name: &str, at: u64, len: u64) -> (crate::job::tests::Scratch, Mapped) {
        let dir = crate::job::tests::scratch(name);
        std::fs::write(dir.join("file"), vec![7; 200_000]).unwrap();
        let file = File::options().read(true).write(true).open(dir.join("file")).unwrap();
        (dir, Mapped::new(&file, at, len).unwrap())
    }

    #[test]
    fn a_range_that_starts_inside_a_page_maps_its_own_bytes_only() {
        let (dir, mut map) = mapped("mapped-range", 70_001, 5_000);
        assert_eq!(map.bytes().len(), 5_000);
        map.bytes().fill(1);
        // SAFETY: the one live slice
        unsafe { map.slice(4_999, 1) }.fill(2);
        drop(map);
        let mut want = vec![7; 200_000];
        want[70_001..75_001].fill(1);
        want[75_000] = 2;
        assert!(std::fs::read(dir.join("file")).unwrap() == want);
    }

    #[test]
    #[should_panic(expected = "2 bytes at 4999 of 5000")]
    fn a_slice_past_the_end_panics_also_where_the_page_goes_on() {
        let (_dir, map) = mapped("mapped-past", 70_001, 5_000);
        // SAFETY: the one live slice
        unsafe { map.slice(4_999, 2) };
    }

    #[test]
    fn a_length_that_overflows_with_the_start_of_its_page_is_refused() {
        let file = File::open("/dev/null").unwrap();
        let refused = Mapped::new(&file, 2, u64::MAX).err().unwrap();
        assert_eq!(refused.kind(), io::ErrorKind::FileTooLarge);
    }
}
