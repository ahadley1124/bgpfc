//! Returning freed memory to the system (`malloc_trim(3)`).

/// Return what the process has freed, and the C library keeps for later, to
/// the system. glibc gives memory back by itself only from the end of its
/// heap, so that after a full table has gone nearly all of it would stay with
/// the process. It takes some milliseconds for each hundred megabytes.
///
/// Another C library than glibc has no such call, and this does nothing.
#[allow(unsafe_code, reason = "malloc_trim takes an integer")]
pub fn give_back_free_memory() {
    #[cfg(all(target_env = "gnu", not(miri)))]
    // SAFETY: `malloc_trim` takes no pointer, may be called by any thread at
    // any time, and touches only memory that is free.
    unsafe {
        crate::ffi::malloc_trim(0);
    }
}

#[cfg(all(test, target_env = "gnu", not(miri)))]
mod tests {
    use super::*;

    fn resident() -> usize {
        let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages = statm.split(' ').nth(1).unwrap().parse::<usize>().unwrap();
        pages * 4096
    }

    /// Small blocks with one kept at the end, which holds the heap up.
    #[test]
    fn freed_memory_goes_back() {
        const MIB: usize = 1 << 20;
        let blocks: Vec<Box<[u8; 1000]>> =
            (0..64 * MIB / 1000).map(|_| Box::new([1; 1000])).collect();
        let last = Box::new([1u8; 1000]);
        let full = resident();
        drop(blocks);
        give_back_free_memory();
        let left = resident();
        assert!(left + 48 * MIB < full, "{full} {left}");
        assert_eq!(last[999], 1);
    }
}
