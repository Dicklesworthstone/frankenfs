//! Thread CPU-affinity primitive for the FUSE session loop.
//!
//! Uses `nix::sched` on Linux so thread pinning stays memory-safe without raw
//! `libc::cpu_set_t` FFI blocks.

/// Restrict the CALLING thread to a single CPU, chosen as the lowest-numbered
/// CPU already in its affinity mask.
///
/// Returns `Some(cpu)` if the thread was narrowed, `None` if it was left alone
/// (already single-CPU, mask unreadable, or the set failed). Best-effort by
/// design: a mount must never fail because a determinism aid did.
#[cfg(target_os = "linux")]
pub fn pin_current_thread_to_one_cpu() -> Option<usize> {
    use nix::sched::{CpuSet, sched_getaffinity, sched_setaffinity};
    use nix::unistd::Pid;

    let current = sched_getaffinity(Pid::from_raw(0)).ok()?;
    let mut allowed = (0..CpuSet::count()).filter(|&cpu| current.is_set(cpu).unwrap_or(false));
    let chosen = allowed.next()?;
    // Already single-CPU: leave it alone. Pinning a one-CPU set is a no-op.
    allowed.next()?;

    let mut only = CpuSet::new();
    only.set(chosen).ok()?;
    sched_setaffinity(Pid::from_raw(0), &only)
        .ok()
        .map(|()| chosen)
}

#[cfg(not(target_os = "linux"))]
pub fn pin_current_thread_to_one_cpu() -> Option<usize> {
    None
}

#[cfg(test)]
mod tests {
    use super::pin_current_thread_to_one_cpu;

    /// The contract that matters to callers: it never panics, and whatever it
    /// reports it must have actually done. Running it twice must be idempotent
    /// -- the second call sees a one-CPU mask and declines.
    #[test]
    fn pinning_is_best_effort_and_idempotent() {
        std::thread::spawn(|| {
            let first = pin_current_thread_to_one_cpu();
            let second = pin_current_thread_to_one_cpu();
            assert_eq!(
                second, None,
                "a thread already on one CPU must not be re-pinned"
            );
            if let Some(cpu) = first {
                assert!(cpu < 8 * std::mem::size_of::<libc::cpu_set_t>());
            }
        })
        .join()
        .expect("pinning must never panic");
    }
}
