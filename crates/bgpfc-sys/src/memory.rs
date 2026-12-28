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

/// How much free memory the C library may keep at the end of the heap of each thread, and from
/// what size on a piece of memory is one of its own, which goes back when it is freed.
#[cfg(all(target_env = "gnu", not(miri)))]
const KEPT: std::ffi::c_int = 1 << 20;

/// Have the C library keep little free memory from the start on. glibc raises these limits by
/// itself, up to 64 and 32 MiB, once a large piece has been freed, for each thread's heap apart;
/// and [`give_back_free_memory`] leaves alone what is free at the end of those heaps, but for the
/// first thread's. A daemon of many threads would so hold many times what it uses.
///
/// And it keeps no small pieces apart in its fast bins, where they are not joined with what is
/// free beside them. The cache that each thread has of such pieces (tcache) holds more, but
/// `mallopt` cannot turn it off: only `GLIBC_TUNABLES` can, before the process starts
/// (`contrib/bgpfcd.service`).
///
/// Before any other thread is there. Another C library than glibc is left as it is.
#[allow(unsafe_code, reason = "mallopt takes integers")]
pub fn keep_little_free_memory() {
    #[cfg(all(target_env = "gnu", not(miri)))]
    {
        // <malloc.h>
        const M_MXFAST: std::ffi::c_int = 1;
        const M_TRIM_THRESHOLD: std::ffi::c_int = -1;
        const M_MMAP_THRESHOLD: std::ffi::c_int = -3;
        for (param, value) in [
            (M_TRIM_THRESHOLD, KEPT),
            (M_MMAP_THRESHOLD, KEPT),
            (M_MXFAST, 0),
        ] {
            // SAFETY: `mallopt` takes no pointer, and changes nothing about memory that is in
            // use. It may be called at any time, and joins what is in the fast bins already.
            unsafe {
                crate::ffi::mallopt(param, value);
            }
        }
    }
}

#[cfg(all(test, target_env = "gnu", not(miri)))]
mod tests {
    use std::sync::{Arc, Barrier, Mutex, PoisonError};

    use super::*;

    /// What a process has resident is that of all its tests: these take turns.
    static TURN: Mutex<()> = Mutex::new(());

    const MIB: usize = 1 << 20;

    fn resident() -> usize {
        let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages = statm.split(' ').nth(1).unwrap().parse::<usize>().unwrap();
        pages * 4096
    }

    /// Small blocks with one kept at the end, which holds the heap up.
    #[test]
    fn freed_memory_goes_back() {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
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

    /// What is free at the end of the heap of a thread that is not the first, after a large
    /// piece was freed, which has glibc keep up to twice as much.
    #[test]
    fn a_thread_keeps_little() {
        a_thread_keeps_little_of::<3000>();
    }

    /// The same of pieces that would go to the fast bins, and stay there.
    #[test]
    fn a_thread_keeps_little_of_small_pieces() {
        a_thread_keeps_little_of::<100>();
    }

    fn a_thread_keeps_little_of<const SIZE: usize>() {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        keep_little_free_memory();
        drop(vec![1u8; 30 * MIB]);
        let step = Arc::new(Barrier::new(2));
        let thread = {
            let step = Arc::clone(&step);
            std::thread::spawn(move || {
                let blocks: Vec<Box<[u8; SIZE]>> =
                    (0..40 * MIB / SIZE).map(|_| Box::new([1; SIZE])).collect();
                // The other thread measures, as that takes memory too.
                step.wait();
                step.wait();
                drop(blocks);
                step.wait();
                step.wait();
            })
        };
        step.wait();
        let full = resident();
        step.wait();
        step.wait();
        let left = resident();
        step.wait();
        thread.join().unwrap();
        assert!(left + 32 * MIB < full, "{full} {left}");
    }
}
