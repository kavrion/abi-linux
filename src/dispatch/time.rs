//! Clock, sleep and interval-timer syscall adapters.
//!
//! The neutral clock/timer state and POSIX timer implementation live in
//! `crate::kernel_services::timer`; this module translates their `KernelResult`
//! values into the Linux `-errno` convention and keeps the timerfd, sleep and
//! `settimeofday` completion glue local to the ABI adapter.

use abi_linux::ErrnoExt;
use core::mem::size_of;

#[cfg(test)]
use crate::kernel_services::timer::nanos_to_timeval;
use crate::kernel_services::timer::{self, nanos_to_timespec};
pub(crate) use crate::kernel_services::timer::{clock_resolution_ns, monotonic_seconds};
use abi_linux::Errno;
use abi_linux::structs::{Itimerspec, Timespec, Timeval};
use abi_linux::time::{CLOCK_REALTIME, NSEC_PER_SEC, tfd};
use kernel_core::KernelResult;
use kernel_core::arch::x86_64::clock;

use super::user::{read_user, user_slice_mut, write_user};
mod posix;
mod settimeofday;
mod sleep;
mod tick;

#[cfg(test)]
pub(crate) use crate::kernel_services::timer::take_expired_real_timers_at as take_expired_timers_at;
#[allow(unused_imports)]
pub(crate) use crate::kernel_services::timer::{
    ALARM_SLOTS, TIMER_TICKS_PER_SEC, calibrate_nanos_per_tick, calibrated_nanos_per_tick,
    get_real_timer, next_alarm_deadline, real_timer_state, set_real_timer,
    take_expired_real_timers_at, take_expired_timers,
};
pub(crate) use tick::tick_deadline_for;

#[cfg(test)]
pub(super) use crate::kernel_services::timer::ClockKind;
pub(super) use crate::kernel_services::timer::{absolute_deadline, clock_kind, clock_now_nanos};
pub(super) use posix::{
    sys_timer_create, sys_timer_delete, sys_timer_getoverrun, sys_timer_gettime, sys_timer_settime,
};
pub(super) use settimeofday::sys_settimeofday;
pub(super) use sleep::{complete_interrupted_sleep, sys_clock_nanosleep, sys_nanosleep};

/// Validate a `timespec` and convert it to nanoseconds.
pub(crate) fn timespec_to_nanos(timespec: Timespec) -> Result<u64, Errno> {
    timer::timespec_to_nanos(timespec).map_err(Errno::from)
}

/// Validate a `timeval` and convert it to nanoseconds.
#[cfg(test)]
fn timeval_to_nanos(value: Timeval) -> Result<u64, Errno> {
    timer::timeval_to_nanos(value).map_err(Errno::from)
}

/// Compute the current `timespec` for a supported clock.
pub(super) fn nominal_timespec(clockid: i32) -> Result<Timespec, Errno> {
    timer::nominal_timespec(clockid).map_err(Errno::from)
}

fn as_i64(result: KernelResult<i64>) -> i64 {
    match result {
        Ok(value) => value,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `getitimer(which, curr)`: report the remaining `ITIMER_REAL` time.
pub(super) fn sys_getitimer(which: u64, ptr: u64) -> i64 {
    as_i64(timer::sys_getitimer(which, ptr).map(|()| 0))
}

/// `setitimer(which, new, old)`: arm, rearm or disarm `ITIMER_REAL`.
pub(super) fn sys_setitimer(which: u64, new_ptr: u64, old_ptr: u64) -> i64 {
    as_i64(timer::sys_setitimer(which, new_ptr, old_ptr).map(|()| 0))
}

/// `alarm(seconds)`: set the one-shot `ITIMER_REAL` and return previous seconds.
pub(super) fn sys_alarm(seconds: u64) -> i64 {
    as_i64(timer::sys_alarm(seconds))
}

/// `clock_gettime(clockid, buf)`.
pub(super) fn sys_clock_gettime(clockid: u64, ptr: u64) -> i64 {
    let timespec = match nominal_timespec(clockid as i32) {
        Ok(timespec) => timespec,
        Err(errno) => return errno.as_i64(),
    };
    write_user(ptr, timespec)
}

/// `clock_getres(clockid, buf)`: resolution of the clock source.
pub(super) fn sys_clock_getres(clockid: u64, ptr: u64) -> i64 {
    let resolution = match clock_resolution_ns(clockid as i32, clock::frequency_hz()) {
        Some(resolution) => resolution,
        None => return Errno::EINVAL.as_i64(),
    };
    write_user(
        ptr,
        Timespec {
            tv_sec: 0,
            tv_nsec: resolution,
        },
    )
}

/// `gettimeofday(tv, tz)`: the timezone argument is ignored.
pub(super) fn sys_gettimeofday(ptr: u64) -> i64 {
    let timespec = match nominal_timespec(CLOCK_REALTIME) {
        Ok(timespec) => timespec,
        Err(errno) => return errno.as_i64(),
    };
    let timeval = Timeval {
        tv_sec: timespec.tv_sec,
        tv_usec: timespec.tv_nsec / 1_000,
    };
    write_user(ptr, timeval)
}

/// Convert nanoseconds to a Linux `timeval` (seconds and microseconds).
fn timeval_from_nanos(nanos: u64) -> (i64, i64) {
    let seconds = (nanos / 1_000_000_000) as i64;
    let micros = ((nanos % 1_000_000_000) / 1_000) as i64;
    (seconds, micros)
}

/// `getrusage(who, usage)`: Linux `struct rusage` (144 bytes on x86_64).
pub(super) fn sys_getrusage(who: u64, usage: u64) -> i64 {
    let who = who as i32;
    if !(-1..=1).contains(&who) {
        return Errno::EINVAL.as_i64();
    }
    let Some(buffer) = user_slice_mut(usage, 144) else {
        return Errno::EFAULT.as_i64();
    };
    buffer.fill(0);
    if who >= 0 {
        let (user_ns, system_ns) = crate::kernel_services::process::cpu_time_ns(
            crate::kernel_services::process::current_pid(),
        )
        .unwrap_or((0, 0));
        let (user_sec, user_usec) = timeval_from_nanos(user_ns);
        let (system_sec, system_usec) = timeval_from_nanos(system_ns);
        buffer[0..8].copy_from_slice(&user_sec.to_le_bytes());
        buffer[8..16].copy_from_slice(&user_usec.to_le_bytes());
        buffer[16..24].copy_from_slice(&system_sec.to_le_bytes());
        buffer[24..32].copy_from_slice(&system_usec.to_le_bytes());
    }
    0
}

/// `time(tloc)`: returns the current realtime seconds.
pub(super) fn sys_time(ptr: u64) -> i64 {
    let timespec = match nominal_timespec(CLOCK_REALTIME) {
        Ok(timespec) => timespec,
        Err(errno) => return errno.as_i64(),
    };
    if ptr != 0 {
        let result = write_user(ptr, timespec.tv_sec);
        if result != 0 {
            return result;
        }
    }
    timespec.tv_sec
}

/// Descriptor table slot of the running process (slot 0 before `process::init`).
fn active_slot() -> usize {
    crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0)
}

/// Validity of a Linux `timespec` stored in an `itimerspec`.
const fn valid_timespec(timespec: Timespec) -> bool {
    timespec.tv_sec >= 0 && timespec.tv_nsec >= 0 && timespec.tv_nsec < NSEC_PER_SEC
}

/// `timerfd_create(clockid, flags)`: install a timerfd descriptor.
pub(super) fn sys_timerfd_create(clockid: u64, flags: u64) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let allowed = tfd::CLOEXEC | tfd::NONBLOCK;
    if flags & !allowed != 0 {
        return Errno::EINVAL.as_i64();
    }
    let create_flags = crate::kernel_services::fd::TimerfdCreateFlags {
        cloexec: flags & tfd::CLOEXEC != 0,
        nonblock: flags & tfd::NONBLOCK != 0,
    };
    let clockid = clockid as u32 as i32;
    match crate::kernel_services::fd::fd_timerfd_create(active_slot(), clockid, create_flags) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `timerfd_settime(fd, flags, new, old)`: arm, rearm or disarm a timerfd.
pub(super) fn sys_timerfd_settime(fd: u64, flags: u64, new_ptr: u64, old_ptr: u64) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let allowed = tfd::TIMER_ABSTIME | tfd::TIMER_CANCEL_ON_SET;
    if flags & !allowed != 0 {
        return Errno::EINVAL.as_i64();
    }
    if new_ptr == 0 {
        return Errno::EFAULT.as_i64();
    }
    let new = match read_user::<Itimerspec>(new_ptr) {
        Ok(new) => new,
        Err(errno) => return errno.as_i64(),
    };
    if !valid_timespec(new.it_value) || !valid_timespec(new.it_interval) {
        return Errno::EINVAL.as_i64();
    }
    let Ok(fd) = decode_fd(fd) else {
        return Errno::EBADF.as_i64();
    };
    let timerfd = match crate::kernel_services::fd::fd_timerfd_state(active_slot(), fd) {
        Ok(timerfd) => timerfd,
        Err(error) => return error.as_errno().as_i64(),
    };
    let cancel_on_set = flags & tfd::TIMER_CANCEL_ON_SET != 0;
    if cancel_on_set && timerfd.clockid() != CLOCK_REALTIME {
        return Errno::EINVAL.as_i64();
    }
    if old_ptr != 0 && user_slice_mut(old_ptr, size_of::<Itimerspec>()).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let set_flags = crate::kernel_services::fd::TimerfdSetFlags {
        abstime: flags & tfd::TIMER_ABSTIME != 0,
        cancel_on_set,
    };
    let (old_value, old_interval) = match timerfd.settime(set_flags, new.it_value, new.it_interval)
    {
        Ok(old) => old,
        Err(error) => return error.as_errno().as_i64(),
    };
    if old_ptr != 0 {
        return write_user(
            old_ptr,
            Itimerspec {
                it_interval: old_interval,
                it_value: old_value,
            },
        );
    }
    0
}

/// `timerfd_gettime(fd, curr)`: report the remaining value and interval.
pub(super) fn sys_timerfd_gettime(fd: u64, curr_ptr: u64) -> i64 {
    let fd = match decode_fd(fd) {
        Ok(fd) => fd,
        Err(errno) => return errno.as_i64(),
    };
    let timerfd = match crate::kernel_services::fd::fd_timerfd_state(active_slot(), fd) {
        Ok(timerfd) => timerfd,
        Err(error) => return error.as_errno().as_i64(),
    };
    let (value, interval) = timerfd.gettime();
    write_user(
        curr_ptr,
        Itimerspec {
            it_interval: interval,
            it_value: value,
        },
    )
}

/// Decode a `timerfd_*` descriptor argument as a non-negative `int`.
fn decode_fd(value: u64) -> Result<u64, Errno> {
    let fd = value as u32 as i32;
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    Ok(fd as u64)
}

#[cfg(test)]
mod tests;
