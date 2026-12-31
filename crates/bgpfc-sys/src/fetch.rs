//! Asking the processor for memory before it is needed (`PREFETCHT0`).

/// Have the processor fetch what is at the start of `there` into its nearest cache, while it goes
/// on with what comes next. It is a hint: nothing is read that the program sees, and nothing waits.
///
/// Time: O(1).
#[cfg_attr(
    all(target_arch = "x86_64", not(miri)),
    expect(unsafe_code, reason = "the hint takes a pointer")
)]
#[inline]
pub fn fetch<T: ?Sized>(there: &T) {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    // SAFETY: SSE is part of x86-64, which is all that the function asks for: the hint may be
    // given any address, and this one is that of a reference.
    unsafe {
        use std::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
        _mm_prefetch::<_MM_HINT_T0>(std::ptr::from_ref(there).cast());
    }
    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    let _ = there;
}
