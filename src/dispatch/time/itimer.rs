//! Linux `getitimer`/`setitimer`/`alarm` over the neutral real-timer service.
//!
//! The service table is keyed by monotonic nanoseconds; this adapter owns the
//! Linux `struct itimerval` (`timeval`) user layout, validation and copies.

use core::mem::size_of;

use abi_linux::Errno;
use abi_linux::structs::{Itimerval, Timeval};
use abi_linux::time::USEC_PER_SEC;
use kernel_core::arch::monotonic_nanos;

use crate::dispatch::user::{read_user, validate_user_write};
use crate::kernel_services::timer;

/// Nanoseconds in one second.
const NANOS_PER_SEC: u64 = 1_000_000_000;
/// Linux `ITIMER_REAL` selector.
const ITIMER_REAL: u64 = 0;

/// Validate a Linux `timeval` and convert it to nanoseconds.
pub(crate) fn timeval_to_nanos(value: Timeval) -> Result<u64, Errno> {
    if value.tv_sec < 0 || !(0..USEC_PER_SEC).contains(&value.tv_usec) {
        return Err(Errno::EINVAL);
    }
    let seconds = u64::try_from(value.tv_sec).map_err(|_| Errno::EINVAL)?;
    let micros = u64::try_from(value.tv_usec).map_err(|_| Errno::EINVAL)?;
    seconds
        .checked_mul(NANOS_PER_SEC)
        .and_then(|base| {
            micros
                .checked_mul(1_000)
                .and_then(|us| base.checked_add(us))
        })
        .ok_or(Errno::EINVAL)
}

/// Convert nanoseconds to a Linux `timeval` with microsecond resolution.
pub(crate) fn nanos_to_timeval(nanos: u64) -> Timeval {
    Timeval {
        tv_sec: i64::try_from(nanos / NANOS_PER_SEC).unwrap_or(i64::MAX),
        tv_usec: ((nanos % NANOS_PER_SEC) / 1_000) as i64,
    }
}

fn itimerval(remaining_ns: u64, interval_ns: u64) -> Itimerval {
    Itimerval {
        it_interval: nanos_to_timeval(interval_ns),
        it_value: nanos_to_timeval(remaining_ns),
    }
}

fn itimerval_bytes(value: Itimerval) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[0..8].copy_from_slice(&value.it_interval.tv_sec.to_le_bytes());
    bytes[8..16].copy_from_slice(&value.it_interval.tv_usec.to_le_bytes());
    bytes[16..24].copy_from_slice(&value.it_value.tv_sec.to_le_bytes());
    bytes[24..32].copy_from_slice(&value.it_value.tv_usec.to_le_bytes());
    bytes
}

/// `getitimer(which, curr)`: report the remaining real interval timer.
pub(crate) fn sys_getitimer(which: u64, ptr: u64) -> i64 {
    if which != ITIMER_REAL {
        return Errno::EINVAL.as_i64();
    }
    let now_ns = monotonic_nanos();
    let pid = crate::kernel_services::process::current_pid();
    let (remaining, interval) = timer::real_timer_state(pid, now_ns).unwrap_or((0, 0));
    super::write_user_bytes(ptr, &itimerval_bytes(itimerval(remaining, interval)))
}

/// `setitimer(which, new, old)`: arm, rearm or disarm the real timer.
pub(crate) fn sys_setitimer(which: u64, new_ptr: u64, old_ptr: u64) -> i64 {
    if which != ITIMER_REAL {
        return Errno::EINVAL.as_i64();
    }
    if new_ptr == 0 {
        return Errno::EFAULT.as_i64();
    }
    let request = match read_user::<Itimerval>(new_ptr) {
        Ok(request) => request,
        Err(errno) => return errno.as_i64(),
    };
    let value_ns = match timeval_to_nanos(request.it_value) {
        Ok(nanos) => nanos,
        Err(errno) => return errno.as_i64(),
    };
    let interval_ns = match timeval_to_nanos(request.it_interval) {
        Ok(nanos) => nanos,
        Err(errno) => return errno.as_i64(),
    };
    if old_ptr != 0 && !validate_user_write(old_ptr, size_of::<Itimerval>()) {
        return Errno::EFAULT.as_i64();
    }
    if value_ns != 0 {
        let _ = timer::calibrate_nanos_per_tick();
    }
    let pid = crate::kernel_services::process::current_pid();
    let now_ns = monotonic_nanos();
    let (old_remaining, old_interval) = timer::real_timer_state(pid, now_ns).unwrap_or((0, 0));
    timer::set_real_timer(pid, now_ns, value_ns, interval_ns);
    if old_ptr != 0 {
        let result = super::write_user_bytes(
            old_ptr,
            &itimerval_bytes(itimerval(old_remaining, old_interval)),
        );
        if result != 0 {
            return result;
        }
    }
    0
}

/// `alarm(seconds)`: set the one-shot real timer and return previous seconds.
pub(crate) fn sys_alarm(seconds: u64) -> i64 {
    let seconds = u64::from(seconds as u32);
    let pid = crate::kernel_services::process::current_pid();
    let now_ns = monotonic_nanos();
    let previous = timer::real_timer_state(pid, now_ns)
        .map(|(remaining, _)| remaining.div_ceil(NANOS_PER_SEC))
        .unwrap_or(0);
    if seconds != 0 {
        let _ = timer::calibrate_nanos_per_tick();
    }
    timer::set_real_timer(pid, now_ns, seconds.saturating_mul(NANOS_PER_SEC), 0);
    i64::try_from(previous).unwrap_or(i64::MAX)
}
