//! Blocking `nanosleep(2)` and `clock_nanosleep(2)`.
//!
//! Sleeps reuse the scheduler's pending `poll` deadline machinery with an
//! empty descriptor set (`nfds == 0`): the caller is marked `Blocked`, the
//! earliest pending deadline becomes the next timer wake-up and completion
//! returns `0` when the tick deadline expires or `EINTR` when a deliverable
//! signal arrives. No busy-wait loop runs in the kernel.
//!
//! Relative sleeps with a non-null `remain` pointer remember their deadline
//! and user pointer in a per-slot table. The `rt_sigreturn` path consumes that
//! entry when a signal handler returns to the interrupted sleep, writing the
//! remaining interval before userspace observes `-EINTR`. Normal completion
//! leaves a stale entry only until its deadline has passed; a later
//! `rt_sigreturn` sees `now >= deadline` and discards it without touching user
//! memory. PID and slot are both checked before writing so a recycled slot
//! cannot target another process.

use abi_linux::ErrnoExt;
use core::mem::size_of;

use abi_linux::Errno;
use abi_linux::structs::Timespec;
use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::timer;
use kernel_core::sync::SpinLock;

use crate::dispatch::user::{read_user, validate_user_write};
use crate::kernel_services::process::MAX_PROCESSES;

#[cfg(test)]
use super::ClockKind;
use super::{
    absolute_deadline, calibrate_nanos_per_tick, clock_kind, clock_now_nanos, nanos_to_timespec,
    tick_deadline_for, timespec_to_nanos,
};

/// Linux `TIMER_ABSTIME` flag shared by `clock_nanosleep` and `timer_settime`.
const TIMER_ABSTIME: u64 = 1;
/// Nanoseconds in one second as an unsigned conversion factor.
#[cfg(test)]
const NANOS_PER_SEC: u64 = 1_000_000_000;

/// One interrupted-sleep bookkeeping entry.
#[derive(Clone, Copy)]
struct SleepEntry {
    active: bool,
    pid: u64,
    deadline_ns: u64,
    remain_ptr: u64,
}

const EMPTY_SLEEP: SleepEntry = SleepEntry {
    active: false,
    pid: 0,
    deadline_ns: 0,
    remain_ptr: 0,
};

static SLEEPS: SpinLock<[SleepEntry; MAX_PROCESSES]> = SpinLock::new([EMPTY_SLEEP; MAX_PROCESSES]);

/// Slot used to key the interrupted-sleep table.
fn sleep_slot() -> usize {
    crate::kernel_services::process::current_slot_lenient().min(MAX_PROCESSES - 1)
}

/// Remember an interrupted sleep so `rt_sigreturn` can write `remain`.
fn remember_sleep(slot: usize, pid: u64, deadline_ns: u64, remain_ptr: u64) {
    let mut sleeps = SLEEPS.lock();
    let Some(entry) = sleeps.get_mut(slot) else {
        return;
    };
    if remain_ptr == 0 {
        *entry = EMPTY_SLEEP;
    } else {
        *entry = SleepEntry {
            active: true,
            pid,
            deadline_ns,
            remain_ptr,
        };
    }
}

/// Drop the interrupted-sleep entry of a slot.
fn clear_sleep(slot: usize) {
    if let Some(entry) = SLEEPS.lock().get_mut(slot) {
        *entry = EMPTY_SLEEP;
    }
}

/// Write the remaining time when a signal handler returns to `nanosleep`.
///
/// Called from `rt_sigreturn` before the interrupted user context resumes.
/// A stale entry whose deadline already elapsed belongs to a sleep that
/// completed normally and is removed without touching user memory.
pub(in crate::dispatch) fn complete_interrupted_sleep() {
    let slot = sleep_slot();
    let pid = crate::kernel_services::process::current_pid();
    let entry = {
        let mut sleeps = SLEEPS.lock();
        let Some(entry) = sleeps.get_mut(slot) else {
            return;
        };
        if !entry.active || entry.pid != pid {
            return;
        }
        let taken = *entry;
        *entry = EMPTY_SLEEP;
        taken
    };
    if entry.remain_ptr == 0 {
        return;
    }
    let now = monotonic_nanos();
    if now < entry.deadline_ns {
        let remaining = nanos_to_timespec(entry.deadline_ns - now);
        let _ = super::write_user_bytes(entry.remain_ptr, &super::timespec_bytes(remaining));
    }
}

/// Whether an unblocked, non-ignored signal is already pending.
fn deliverable_pending() -> bool {
    let pending = crate::kernel_services::process::current_sig_pending();
    if pending == 0 {
        return false;
    }
    if pending & crate::kernel_services::signals::KILL_BIT != 0 {
        return true;
    }
    let mut candidates = pending;
    while let Some(signal) = crate::kernel_services::signals::lowest_signal(candidates) {
        let bit = crate::kernel_services::signals::signal_bit(signal);
        candidates &= !bit;
        let action = crate::kernel_services::process::signal_action(signal);
        // `signal` comes from the service pending mask and is already neutral.
        if crate::kernel_services::signals::disposition(action, signal)
            != crate::kernel_services::signals::Disposition::Ignore
        {
            return true;
        }
    }
    false
}

/// Validate the optional `remain` pointer up front.
fn check_remain(ptr: u64) -> Result<(), Errno> {
    if ptr == 0 || validate_user_write(ptr, size_of::<Timespec>()) {
        Ok(())
    } else {
        Err(Errno::EFAULT)
    }
}

/// Block the caller until `deadline_ns` (monotonic) or a deliverable signal.
fn sleep_until(deadline_ns: u64, remain_ptr: u64) -> i64 {
    let now_ns = monotonic_nanos();
    if deadline_ns <= now_ns {
        return 0;
    }
    let slot = sleep_slot();
    if deliverable_pending() {
        if remain_ptr != 0 {
            let _ = super::write_user_bytes(
                remain_ptr,
                &super::timespec_bytes(nanos_to_timespec(deadline_ns - now_ns)),
            );
        }
        return Errno::EINTR.as_i64();
    }
    remember_sleep(
        slot,
        crate::kernel_services::process::current_pid(),
        deadline_ns,
        remain_ptr,
    );
    let _ = calibrate_nanos_per_tick();
    let deadline_ticks = tick_deadline_for(now_ns, deadline_ns, timer::ticks());
    match crate::kernel_services::process::block_on_poll(0, 0, Some(deadline_ticks)) {
        Ok(()) => 0,
        Err(error) => {
            clear_sleep(slot);
            error.as_errno().as_i64()
        }
    }
}

/// `nanosleep(request, remain)`.
pub(crate) fn sys_nanosleep(request_ptr: u64, remain_ptr: u64) -> i64 {
    let request = match read_user::<Timespec>(request_ptr) {
        Ok(request) => request,
        Err(errno) => return errno.as_i64(),
    };
    let duration_ns = match timespec_to_nanos(request) {
        Ok(nanos) => nanos,
        Err(errno) => return errno.as_i64(),
    };
    if duration_ns == 0 {
        return 0;
    }
    if let Err(errno) = check_remain(remain_ptr) {
        return errno.as_i64();
    }
    let deadline_ns = monotonic_nanos().saturating_add(duration_ns);
    sleep_until(deadline_ns, remain_ptr)
}

/// `clock_nanosleep(clockid, flags, request, remain)`.
///
/// `TIMER_ABSTIME` interprets `request` in the selected clock; the `remain`
/// argument is only written for relative waits, matching Linux.
pub(crate) fn sys_clock_nanosleep(
    clockid: u64,
    flags: u64,
    request_ptr: u64,
    remain_ptr: u64,
) -> i64 {
    let clockid = clockid as i32;
    let Some(kind) = clock_kind(clockid) else {
        return Errno::EINVAL.as_i64();
    };
    if flags & !TIMER_ABSTIME != 0 {
        return Errno::EINVAL.as_i64();
    }
    let request = match read_user::<Timespec>(request_ptr) {
        Ok(request) => request,
        Err(errno) => return errno.as_i64(),
    };
    let value_ns = match timespec_to_nanos(request) {
        Ok(nanos) => nanos,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = flags & TIMER_ABSTIME != 0;
    let now_ns = monotonic_nanos();
    let deadline_ns = if absolute {
        if value_ns == 0 {
            return 0;
        }
        let now_clock_ns = clock_now_nanos(kind, now_ns);
        match absolute_deadline(now_ns, now_clock_ns, value_ns) {
            Some(deadline) => deadline,
            None => return 0,
        }
    } else {
        if value_ns == 0 {
            return 0;
        }
        now_ns.saturating_add(value_ns)
    };
    if !absolute && let Err(errno) = check_remain(remain_ptr) {
        return errno.as_i64();
    }
    sleep_until(deadline_ns, if absolute { 0 } else { remain_ptr })
}

#[cfg(test)]
mod tests {
    use abi_linux::time::{
        CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
        CLOCK_REALTIME, CLOCK_REALTIME_COARSE,
    };
    use kernel_core::time::realtime_epoch;

    use super::*;

    #[test]
    fn sleep_clock_ids_match_the_linux_numbers() {
        assert_eq!(CLOCK_REALTIME, 0);
        assert_eq!(CLOCK_MONOTONIC, 1);
        assert_eq!(CLOCK_MONOTONIC_RAW, 4);
        assert_eq!(CLOCK_REALTIME_COARSE, 5);
        assert_eq!(CLOCK_MONOTONIC_COARSE, 6);
        assert_eq!(CLOCK_BOOTTIME, 7);
    }

    #[test]
    fn absolute_deadlines_respect_the_selected_clock() {
        assert_eq!(absolute_deadline(100, 100, 100), None);
        assert_eq!(absolute_deadline(100, 100, 50), None);
        assert_eq!(absolute_deadline(100, 100, 250), Some(250));
        assert_eq!(absolute_deadline(1_000, 500, 750), Some(1_250));
        assert_eq!(
            absolute_deadline(u64::MAX - 10, 0, u64::MAX),
            Some(u64::MAX)
        );
    }

    #[test]
    fn clock_now_offsets_realtime_by_the_boot_epoch() {
        let now = 5 * NANOS_PER_SEC;
        let realtime = clock_now_nanos(ClockKind::Realtime, now);
        let monotonic = clock_now_nanos(ClockKind::Monotonic, now);
        assert_eq!(monotonic, now);
        let epoch = realtime_epoch().max(0) as u64;
        assert_eq!(realtime, epoch.saturating_mul(NANOS_PER_SEC) + now);
    }

    #[test]
    fn sigreturn_writes_remaining_time_only_for_an_active_sleep() {
        use core::ffi::c_void;
        use core::sync::atomic::{AtomicU64, Ordering};

        use crate::kernel_services::process::test_support::{self, TABLE_TEST_LOCK};
        use kernel_core::task::TaskState;

        unsafe extern "C" {
            fn mmap(
                addr: *mut c_void,
                len: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: i64,
            ) -> *mut c_void;
        }

        const PAGE_BASE: usize = 0x006C_0000;
        static PAGE: AtomicU64 = AtomicU64::new(0);
        let _table = TABLE_TEST_LOCK.lock();
        test_support::clear();
        test_support::install(0, 1, TaskState::Running);
        test_support::set_current(0);

        let current = PAGE.load(Ordering::Relaxed);
        let page = if current != 0 {
            current
        } else {
            // SAFETY: test-only fixed anonymous mapping in the low user window.
            let ptr = unsafe {
                mmap(
                    PAGE_BASE as *mut c_void,
                    0x1000,
                    1 | 2,
                    0x02 | 0x20 | 0x10_0000,
                    -1,
                    0,
                )
            };
            assert_ne!(ptr as isize, -1);
            PAGE.store(ptr as u64, Ordering::Relaxed);
            ptr as u64
        };

        let target = page + 0x100;
        // SAFETY: target..target+16 stays inside the mapped scratch page.
        unsafe { (target as *mut Timespec).write_unaligned(Timespec::new(77, 777)) };
        let deadline = monotonic_nanos().saturating_add(500_000_000);
        remember_sleep(
            0,
            crate::kernel_services::process::current_pid(),
            deadline,
            target,
        );
        complete_interrupted_sleep();
        // SAFETY: target..target+16 stays inside the mapped scratch page.
        let remaining = unsafe { (target as *const Timespec).read_unaligned() };
        assert_eq!(remaining.tv_sec, 0);
        assert!(remaining.tv_nsec > 0 && remaining.tv_nsec <= 500_000_000);

        // The entry was consumed: a second sigreturn leaves the buffer alone.
        // SAFETY: target..target+16 stays inside the mapped scratch page.
        unsafe { (target as *mut Timespec).write_unaligned(Timespec::new(77, 777)) };
        complete_interrupted_sleep();
        // SAFETY: target..target+16 stays inside the mapped scratch page.
        let after = unsafe { (target as *const Timespec).read_unaligned() };
        assert_eq!(after, Timespec::new(77, 777));

        // A stale entry whose deadline elapsed (normal completion) is dropped
        // without writing user memory.
        remember_sleep(
            0,
            crate::kernel_services::process::current_pid(),
            monotonic_nanos().saturating_sub(1),
            target,
        );
        complete_interrupted_sleep();
        // SAFETY: target..target+16 stays inside the mapped scratch page.
        let stale = unsafe { (target as *const Timespec).read_unaligned() };
        assert_eq!(stale, Timespec::new(77, 777));
        test_support::clear();
    }
}
